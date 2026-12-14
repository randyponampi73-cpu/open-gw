//! Shared canonical conversation CRUD, message persistence, and deterministic context builder
//! strictly isolated per `(workspace_id, project_id)` (PRD Section 9).

use open_core::{ConversationId, MessageId};
use open_provider::{
    CanonicalMessage, ContentPart, MessageMeta, MessageRole, TokenUsage, UsageStatus,
};
use open_storage::{
    ConversationRecord, Database, NewConversation, NewStoredMessage, StorageError,
    StoredMessageRecord,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const DEFAULT_FALLBACK_CONTEXT_TOKENS: u32 = 8_192;
const PER_MESSAGE_OVERHEAD_TOKENS: u32 = 4;

#[derive(Debug, Error)]
pub enum ConversationError {
    #[error("conversation validation error: {0}")]
    Validation(String),

    #[error("conversation '{0}' not found in this project")]
    NotFound(String),

    #[error("context window budget exceeded: {0}")]
    ContextLengthExceeded(String),

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateConversationInput {
    pub title: Option<String>,
    pub system_prompt: Option<String>,
    pub default_provider_id: Option<String>,
    pub default_model_id: Option<String>,
}

/// Public message view including parsed canonical `parts` and per-turn provider/model attribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConversationMessageView {
    pub id: String,
    pub conversation_id: String,
    pub seq: i64,
    pub role: MessageRole,
    pub parts: Vec<ContentPart>,
    pub provider_id: Option<String>,
    pub model_id: Option<String>,
    pub usage_status: UsageStatus,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
    pub created_at: String,
}

/// Output of the deterministic context window builder (PRD Section 9.3).
#[derive(Debug, Clone)]
pub struct BuiltContext {
    pub messages: Vec<CanonicalMessage>,
    pub dropped_historical_messages: usize,
    /// Heuristic token estimate (clearly marked ESTIMATED, never claiming exact provider tokenizer).
    pub estimated_input_tokens: u32,
}

pub struct ConversationService;

impl ConversationService {
    /// Creates a new conversation strictly inside `(workspace_id, project_id)`.
    pub async fn create(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        created_by_user_id: Option<&str>,
        created_by_api_key_id: Option<&str>,
        input: CreateConversationInput,
    ) -> Result<ConversationRecord, ConversationError> {
        let title = input
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("New Conversation");
        if title.chars().count() > 200 {
            return Err(ConversationError::Validation(
                "Conversation title must not exceed 200 characters".to_owned(),
            ));
        }

        let system_prompt = input
            .system_prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let record = db
            .create_conversation(&NewConversation {
                id: ConversationId::generate().as_str().to_owned(),
                workspace_id: workspace_id.to_owned(),
                project_id: project_id.to_owned(),
                title: title.to_owned(),
                system_prompt,
                default_provider_id: input.default_provider_id,
                default_model_id: input.default_model_id,
                created_by_user_id: created_by_user_id.map(str::to_owned),
                created_by_api_key_id: created_by_api_key_id.map(str::to_owned),
            })
            .await?;

        Ok(record)
    }

    pub async fn get(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        conversation_id: &str,
    ) -> Result<ConversationRecord, ConversationError> {
        db.find_conversation_in_project(workspace_id, project_id, conversation_id)
            .await?
            .ok_or_else(|| ConversationError::NotFound(conversation_id.to_owned()))
    }

    pub async fn list(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ConversationRecord>, ConversationError> {
        Ok(db
            .list_conversations_in_project(workspace_id, project_id, limit, offset)
            .await?)
    }

    pub async fn delete(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        conversation_id: &str,
    ) -> Result<(), ConversationError> {
        let deleted = db
            .soft_delete_conversation_in_project(workspace_id, project_id, conversation_id)
            .await?;
        if !deleted {
            return Err(ConversationError::NotFound(conversation_id.to_owned()));
        }
        Ok(())
    }

    pub async fn list_messages(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        conversation_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ConversationMessageView>, ConversationError> {
        // Verify ownership strictly inside (workspace_id, project_id) first.
        let _ = Self::get(db, workspace_id, project_id, conversation_id).await?;
        let rows = db
            .list_messages_in_conversation(workspace_id, project_id, conversation_id, limit, offset)
            .await?;
        Ok(rows.into_iter().map(stored_to_view).collect())
    }

    /// Loads canonical messages from a project-owned conversation in chronological (`seq ASC`) order.
    pub async fn load_canonical_history(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        conversation_id: &str,
    ) -> Result<(ConversationRecord, Vec<CanonicalMessage>), ConversationError> {
        let conv = Self::get(db, workspace_id, project_id, conversation_id).await?;
        let rows = db
            .list_messages_in_conversation(workspace_id, project_id, conversation_id, 500, 0)
            .await?;
        let history = rows
            .into_iter()
            .map(|r| {
                let view = stored_to_view(r);
                CanonicalMessage {
                    role: view.role,
                    parts: view.parts,
                    meta: MessageMeta {
                        provider_id: view.provider_id,
                        model_id: view.model_id,
                        usage_status: view.usage_status,
                    },
                }
            })
            .collect();
        Ok((conv, history))
    }

    /// Atomically persists the incoming new messages and the assistant's reply into `messages`,
    /// preserving per-message `provider_id`, `model_id`, and `usage_status` (PRD Sections 9.1 & 9.4).
    #[allow(clippy::too_many_arguments)]
    pub async fn persist_turn(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        conversation_id: &str,
        incoming_messages: &[CanonicalMessage],
        assistant_message: &CanonicalMessage,
        provider_id: &str,
        model_id: &str,
        usage: &TokenUsage,
        request_record_id: Option<&str>,
    ) -> Result<Vec<StoredMessageRecord>, ConversationError> {
        let mut to_insert = Vec::with_capacity(incoming_messages.len() + 1);

        for msg in incoming_messages {
            let content_json = serde_json::to_string(&msg.parts)
                .map_err(|err| ConversationError::Validation(err.to_string()))?;
            to_insert.push(NewStoredMessage {
                id: MessageId::generate().as_str().to_owned(),
                role: role_to_str(msg.role).to_owned(),
                content_json,
                provider_id: None,
                model_id: None,
                usage_status: "unknown".to_owned(),
                prompt_tokens: None,
                completion_tokens: None,
                total_tokens: None,
                request_record_id: request_record_id.map(str::to_owned),
            });
        }

        let assistant_json = serde_json::to_string(&assistant_message.parts)
            .map_err(|err| ConversationError::Validation(err.to_string()))?;
        let (usage_status_str, prompt, completion, total) = match usage.status {
            UsageStatus::Reported => (
                "reported",
                usage.prompt_tokens.map(i64::from),
                usage.completion_tokens.map(i64::from),
                usage.total_tokens.map(i64::from),
            ),
            UsageStatus::Estimated => (
                "estimated",
                usage.prompt_tokens.map(i64::from),
                usage.completion_tokens.map(i64::from),
                usage.total_tokens.map(i64::from),
            ),
            UsageStatus::Unknown => ("unknown", None, None, None),
        };

        to_insert.push(NewStoredMessage {
            id: MessageId::generate().as_str().to_owned(),
            role: role_to_str(assistant_message.role).to_owned(),
            content_json: assistant_json,
            provider_id: Some(provider_id.to_owned()),
            model_id: Some(model_id.to_owned()),
            usage_status: usage_status_str.to_owned(),
            prompt_tokens: prompt,
            completion_tokens: completion,
            total_tokens: total,
            request_record_id: request_record_id.map(str::to_owned),
        });

        Ok(db
            .append_messages_to_conversation(workspace_id, project_id, conversation_id, &to_insert)
            .await?)
    }
}

/// Deterministic context window builder (PRD Section 9.3):
/// - Preserves strict chronological ordering.
/// - Pins conversation `system_prompt` and system messages at the front.
/// - Drops oldest non-system historical turns first when over budget.
/// - NEVER truncates or drops the latest incoming messages; returns `ContextLengthExceeded`
///   if pinned system prompts + latest incoming messages cannot fit in `max_input_tokens`.
pub fn build_context_window(
    conversation_system_prompt: Option<&str>,
    history: &[CanonicalMessage],
    incoming: &[CanonicalMessage],
    max_input_tokens: Option<u32>,
) -> Result<BuiltContext, ConversationError> {
    let budget = max_input_tokens
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_FALLBACK_CONTEXT_TOKENS);

    let mut pinned_system: Vec<CanonicalMessage> = Vec::new();
    if let Some(prompt) = conversation_system_prompt
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        pinned_system.push(CanonicalMessage {
            role: MessageRole::System,
            parts: vec![ContentPart::Text {
                text: prompt.to_owned(),
            }],
            meta: MessageMeta::default(),
        });
    }

    let mut non_system_history: Vec<CanonicalMessage> = Vec::new();
    for msg in history {
        if msg.role == MessageRole::System {
            pinned_system.push(msg.clone());
        } else {
            non_system_history.push(msg.clone());
        }
    }

    let mut incoming_system: Vec<CanonicalMessage> = Vec::new();
    let mut incoming_turns: Vec<CanonicalMessage> = Vec::new();
    for msg in incoming {
        if msg.role == MessageRole::System {
            incoming_system.push(msg.clone());
        } else {
            incoming_turns.push(msg.clone());
        }
    }
    pinned_system.extend(incoming_system);

    let pinned_tokens: u32 = pinned_system
        .iter()
        .map(estimate_message_tokens)
        .fold(0u32, u32::saturating_add);
    let incoming_tokens: u32 = incoming_turns
        .iter()
        .map(estimate_message_tokens)
        .fold(0u32, u32::saturating_add);

    let mandatory_tokens = pinned_tokens.saturating_add(incoming_tokens);
    if mandatory_tokens > budget {
        return Err(ConversationError::ContextLengthExceeded(format!(
            "Pinned system prompt and latest turn require ~{mandatory_tokens} estimated tokens, exceeding budget of {budget}"
        )));
    }

    let remaining = budget.saturating_sub(mandatory_tokens);
    let mut kept_history_rev: Vec<CanonicalMessage> = Vec::new();
    let mut used_history_tokens = 0u32;

    for msg in non_system_history.iter().rev() {
        let cost = estimate_message_tokens(msg);
        if used_history_tokens.saturating_add(cost) <= remaining {
            used_history_tokens = used_history_tokens.saturating_add(cost);
            kept_history_rev.push(msg.clone());
        } else {
            break;
        }
    }
    kept_history_rev.reverse();

    let dropped_historical_messages = non_system_history
        .len()
        .saturating_sub(kept_history_rev.len());

    let mut messages =
        Vec::with_capacity(pinned_system.len() + kept_history_rev.len() + incoming_turns.len());
    messages.extend(pinned_system);
    messages.extend(kept_history_rev);
    messages.extend(incoming_turns);

    Ok(BuiltContext {
        messages,
        dropped_historical_messages,
        estimated_input_tokens: mandatory_tokens.saturating_add(used_history_tokens),
    })
}

/// Simple deterministic heuristic (~4 chars/token + message framing). Explicitly an estimate,
/// never presented as a provider's exact tokenizer count (PRD Section 11).
#[must_use]
pub fn estimate_message_tokens(msg: &CanonicalMessage) -> u32 {
    let mut total = PER_MESSAGE_OVERHEAD_TOKENS;
    for part in &msg.parts {
        let part_tokens = match part {
            ContentPart::Text { text } => estimate_str_tokens(text),
            ContentPart::Image { .. } => 256,
            ContentPart::ToolCall {
                name, arguments, ..
            } => estimate_str_tokens(name).saturating_add(estimate_str_tokens(arguments)),
            ContentPart::ToolResult { content, .. } => estimate_str_tokens(content),
        };
        total = total.saturating_add(part_tokens);
    }
    total
}

fn estimate_str_tokens(s: &str) -> u32 {
    let chars = u32::try_from(s.chars().count()).unwrap_or(u32::MAX);
    chars.saturating_add(3) / 4
}

fn role_to_str(role: MessageRole) -> &'static str {
    match role {
        MessageRole::System => "system",
        MessageRole::User => "user",
        MessageRole::Assistant => "assistant",
        MessageRole::Tool => "tool",
    }
}

fn parse_role(raw: &str) -> MessageRole {
    match raw {
        "system" => MessageRole::System,
        "assistant" => MessageRole::Assistant,
        "tool" => MessageRole::Tool,
        _ => MessageRole::User,
    }
}

fn parse_usage_status(raw: &str) -> UsageStatus {
    match raw {
        "reported" => UsageStatus::Reported,
        "estimated" => UsageStatus::Estimated,
        _ => UsageStatus::Unknown,
    }
}

fn stored_to_view(r: StoredMessageRecord) -> ConversationMessageView {
    let parts = serde_json::from_str::<Vec<ContentPart>>(&r.content_json).unwrap_or_default();
    ConversationMessageView {
        id: r.id,
        conversation_id: r.conversation_id,
        seq: r.seq,
        role: parse_role(&r.role),
        parts,
        provider_id: r.provider_id,
        model_id: r.model_id,
        usage_status: parse_usage_status(&r.usage_status),
        prompt_tokens: r.prompt_tokens,
        completion_tokens: r.completion_tokens,
        total_tokens: r.total_tokens,
        created_at: r.created_at,
    }
}

#[cfg(test)]
mod tests {
    use open_config::StorageConfig;
    use open_identity::{IdentityService, SetupRequest};
    use open_security::{KeyRing, MasterKey, MasterKeySource};
    use tempfile::TempDir;

    use super::*;

    fn text_msg(role: MessageRole, text: &str) -> CanonicalMessage {
        CanonicalMessage {
            role,
            parts: vec![ContentPart::Text {
                text: text.to_owned(),
            }],
            meta: MessageMeta::default(),
        }
    }

    #[test]
    fn context_builder_pins_system_and_trims_oldest_history_deterministically() {
        let history = vec![
            text_msg(MessageRole::User, &"a".repeat(200)),
            text_msg(MessageRole::Assistant, &"b".repeat(200)),
            text_msg(MessageRole::User, "recent question"),
            text_msg(MessageRole::Assistant, "recent answer"),
        ];
        let incoming = vec![text_msg(MessageRole::User, "latest turn")];

        let built = build_context_window(Some("You are OPEN."), &history, &incoming, Some(45));
        assert!(built.is_ok(), "unexpected error: {built:?}");
        if let Ok(ctx) = built {
            assert_eq!(ctx.dropped_historical_messages, 2);
            assert_eq!(ctx.messages.len(), 4);
            assert_eq!(ctx.messages[0].role, MessageRole::System);
            assert!(
                matches!(&ctx.messages[1].parts[0], ContentPart::Text { text } if text == "recent question")
            );
            assert!(
                matches!(&ctx.messages[3].parts[0], ContentPart::Text { text } if text == "latest turn")
            );
        }
    }

    #[test]
    fn context_builder_errors_when_latest_turn_exceeds_budget() {
        let incoming = vec![text_msg(MessageRole::User, &"x".repeat(400))];
        let err = build_context_window(Some("system"), &[], &incoming, Some(20));
        assert!(matches!(
            err,
            Err(ConversationError::ContextLengthExceeded(_))
        ));
    }

    #[tokio::test]
    async fn conversation_crud_persists_cross_provider_turns_and_isolates_projects() {
        let tmp = TempDir::new().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else {
            return;
        };

        let db = Database::connect_and_migrate(&StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            database_path: None,
            max_connections: 4,
            busy_timeout_ms: 5_000,
        })
        .await;
        assert!(db.is_ok());
        let Ok(db) = db else {
            return;
        };

        let key = MasterKey::generate("v1").ok();
        assert!(key.is_some());
        let Some(key) = key else {
            return;
        };
        let ring = KeyRing::from_single(key, MasterKeySource::InMemory);
        let setup = IdentityService::bootstrap_setup(
            &db,
            &ring,
            SetupRequest {
                username: "admin".to_owned(),
                email: None,
                workspace_name: "Default".to_owned(),
                project_name: "Project A".to_owned(),
            },
            "strong-conv-test-password",
        )
        .await;
        assert!(setup.is_ok());
        let Ok(setup) = setup else {
            return;
        };

        let proj_b =
            IdentityService::create_project(&db, &setup.workspace.id, "proj-b", "Project B").await;
        assert!(proj_b.is_ok());
        let Ok(proj_b) = proj_b else {
            return;
        };

        let conv = ConversationService::create(
            &db,
            &setup.workspace.id,
            &setup.project.id,
            None,
            None,
            CreateConversationInput {
                title: Some("Cross-provider thread".to_owned()),
                system_prompt: Some("Be helpful.".to_owned()),
                default_provider_id: None,
                default_model_id: None,
            },
        )
        .await;
        assert!(conv.is_ok());
        let Ok(conv) = conv else {
            return;
        };

        // Turn 1 via provider_a
        let t1 = ConversationService::persist_turn(
            &db,
            &setup.workspace.id,
            &setup.project.id,
            &conv.id,
            &[text_msg(MessageRole::User, "Hi from user")],
            &text_msg(MessageRole::Assistant, "Reply from A"),
            "provider_a",
            "model_a",
            &TokenUsage {
                prompt_tokens: Some(5),
                completion_tokens: Some(4),
                total_tokens: Some(9),
                status: UsageStatus::Reported,
            },
            None,
        )
        .await;
        assert!(t1.is_ok());

        // Turn 2 via provider_b in same conversation
        let t2 = ConversationService::persist_turn(
            &db,
            &setup.workspace.id,
            &setup.project.id,
            &conv.id,
            &[text_msg(MessageRole::User, "Follow up")],
            &text_msg(MessageRole::Assistant, "Reply from B"),
            "provider_b",
            "model_b",
            &TokenUsage {
                prompt_tokens: None,
                completion_tokens: None,
                total_tokens: None,
                status: UsageStatus::Unknown,
            },
            None,
        )
        .await;
        assert!(t2.is_ok());

        // Project B MUST NOT see Project A's conversation!
        let cross_get =
            ConversationService::get(&db, &setup.workspace.id, &proj_b.id, &conv.id).await;
        assert!(matches!(cross_get, Err(ConversationError::NotFound(_))));

        // Project A sees all 4 messages in order with provider attribution intact
        let msgs = ConversationService::list_messages(
            &db,
            &setup.workspace.id,
            &setup.project.id,
            &conv.id,
            50,
            0,
        )
        .await;
        assert!(msgs.is_ok());
        if let Ok(list) = msgs {
            assert_eq!(list.len(), 4);
            assert_eq!(list[1].provider_id.as_deref(), Some("provider_a"));
            assert_eq!(list[3].provider_id.as_deref(), Some("provider_b"));
            assert_eq!(list[3].usage_status, UsageStatus::Unknown);
            assert_eq!(list[3].total_tokens, None);
        }

        db.close().await;
    }
}
