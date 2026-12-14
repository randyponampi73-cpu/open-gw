use serde::{Deserialize, Serialize};

use crate::db::now_rfc3339;
use crate::{Database, StorageError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationRecord {
    pub id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub title: String,
    pub system_prompt: Option<String>,
    pub default_provider_id: Option<String>,
    pub default_model_id: Option<String>,
    pub created_by_user_id: Option<String>,
    pub created_by_api_key_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub deleted_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewConversation {
    pub id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub title: String,
    pub system_prompt: Option<String>,
    pub default_provider_id: Option<String>,
    pub default_model_id: Option<String>,
    pub created_by_user_id: Option<String>,
    pub created_by_api_key_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessageRecord {
    pub id: String,
    pub conversation_id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub seq: i64,
    pub role: String,
    pub content_json: String,
    pub provider_id: Option<String>,
    pub model_id: Option<String>,
    pub usage_status: String,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
    pub request_record_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewStoredMessage {
    pub id: String,
    pub role: String,
    pub content_json: String,
    pub provider_id: Option<String>,
    pub model_id: Option<String>,
    pub usage_status: String,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
    pub request_record_id: Option<String>,
}

impl Database {
    pub async fn create_conversation(
        &self,
        input: &NewConversation,
    ) -> Result<ConversationRecord, StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO conversations (
                id, workspace_id, project_id, title, system_prompt,
                default_provider_id, default_model_id,
                created_by_user_id, created_by_api_key_id,
                created_at, updated_at, deleted_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, NULL)
            "#,
            input.id,
            input.workspace_id,
            input.project_id,
            input.title,
            input.system_prompt,
            input.default_provider_id,
            input.default_model_id,
            input.created_by_user_id,
            input.created_by_api_key_id,
            now
        )
        .execute(self.pool())
        .await?;

        self.find_conversation_in_project(&input.workspace_id, &input.project_id, &input.id)
            .await?
            .ok_or_else(|| {
                StorageError::Invariant("conversation missing immediately after insert".to_owned())
            })
    }

    pub async fn find_conversation_in_project(
        &self,
        workspace_id: &str,
        project_id: &str,
        conversation_id: &str,
    ) -> Result<Option<ConversationRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, workspace_id, project_id, title, system_prompt,
                   default_provider_id, default_model_id,
                   created_by_user_id, created_by_api_key_id,
                   created_at, updated_at, deleted_at
            FROM conversations
            WHERE workspace_id = ?1 AND project_id = ?2 AND id = ?3 AND deleted_at IS NULL
            LIMIT 1
            "#,
            workspace_id,
            project_id,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| ConversationRecord {
            id: r.id,
            workspace_id: r.workspace_id,
            project_id: r.project_id,
            title: r.title,
            system_prompt: r.system_prompt,
            default_provider_id: r.default_provider_id,
            default_model_id: r.default_model_id,
            created_by_user_id: r.created_by_user_id,
            created_by_api_key_id: r.created_by_api_key_id,
            created_at: r.created_at,
            updated_at: r.updated_at,
            deleted_at: r.deleted_at,
        }))
    }

    pub async fn find_conversation_in_workspace(
        &self,
        workspace_id: &str,
        conversation_id: &str,
    ) -> Result<Option<ConversationRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, workspace_id, project_id, title, system_prompt,
                   default_provider_id, default_model_id,
                   created_by_user_id, created_by_api_key_id,
                   created_at, updated_at, deleted_at
            FROM conversations
            WHERE workspace_id = ?1 AND id = ?2 AND deleted_at IS NULL
            LIMIT 1
            "#,
            workspace_id,
            conversation_id
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| ConversationRecord {
            id: r.id,
            workspace_id: r.workspace_id,
            project_id: r.project_id,
            title: r.title,
            system_prompt: r.system_prompt,
            default_provider_id: r.default_provider_id,
            default_model_id: r.default_model_id,
            created_by_user_id: r.created_by_user_id,
            created_by_api_key_id: r.created_by_api_key_id,
            created_at: r.created_at,
            updated_at: r.updated_at,
            deleted_at: r.deleted_at,
        }))
    }

    pub async fn list_conversations_in_project(
        &self,
        workspace_id: &str,
        project_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ConversationRecord>, StorageError> {
        let clamped_limit = limit.clamp(1, 200);
        let clamped_offset = offset.max(0);
        let rows = sqlx::query!(
            r#"
            SELECT id, workspace_id, project_id, title, system_prompt,
                   default_provider_id, default_model_id,
                   created_by_user_id, created_by_api_key_id,
                   created_at, updated_at, deleted_at
            FROM conversations
            WHERE workspace_id = ?1 AND project_id = ?2 AND deleted_at IS NULL
            ORDER BY updated_at DESC, created_at DESC
            LIMIT ?3 OFFSET ?4
            "#,
            workspace_id,
            project_id,
            clamped_limit,
            clamped_offset
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ConversationRecord {
                id: r.id,
                workspace_id: r.workspace_id,
                project_id: r.project_id,
                title: r.title,
                system_prompt: r.system_prompt,
                default_provider_id: r.default_provider_id,
                default_model_id: r.default_model_id,
                created_by_user_id: r.created_by_user_id,
                created_by_api_key_id: r.created_by_api_key_id,
                created_at: r.created_at,
                updated_at: r.updated_at,
                deleted_at: r.deleted_at,
            })
            .collect())
    }

    pub async fn list_conversations_in_workspace(
        &self,
        workspace_id: &str,
        project_id: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<ConversationRecord>, StorageError> {
        let clamped_limit = limit.clamp(1, 200);
        let clamped_offset = offset.max(0);
        let rows = sqlx::query!(
            r#"
            SELECT id, workspace_id, project_id, title, system_prompt,
                   default_provider_id, default_model_id,
                   created_by_user_id, created_by_api_key_id,
                   created_at, updated_at, deleted_at
            FROM conversations
            WHERE workspace_id = ?1
              AND (?2 IS NULL OR project_id = ?2)
              AND deleted_at IS NULL
            ORDER BY updated_at DESC, created_at DESC
            LIMIT ?3 OFFSET ?4
            "#,
            workspace_id,
            project_id,
            clamped_limit,
            clamped_offset
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ConversationRecord {
                id: r.id,
                workspace_id: r.workspace_id,
                project_id: r.project_id,
                title: r.title,
                system_prompt: r.system_prompt,
                default_provider_id: r.default_provider_id,
                default_model_id: r.default_model_id,
                created_by_user_id: r.created_by_user_id,
                created_by_api_key_id: r.created_by_api_key_id,
                created_at: r.created_at,
                updated_at: r.updated_at,
                deleted_at: r.deleted_at,
            })
            .collect())
    }

    pub async fn soft_delete_conversation_in_project(
        &self,
        workspace_id: &str,
        project_id: &str,
        conversation_id: &str,
    ) -> Result<bool, StorageError> {
        let now = now_rfc3339()?;
        let res = sqlx::query!(
            r#"
            UPDATE conversations
            SET deleted_at = ?4, updated_at = ?4
            WHERE workspace_id = ?1 AND project_id = ?2 AND id = ?3 AND deleted_at IS NULL
            "#,
            workspace_id,
            project_id,
            conversation_id,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Atomically appends ordered canonical messages to a conversation strictly inside
    /// `(workspace_id, project_id)`, assigning monotonic `seq` values and updating `updated_at`.
    pub async fn append_messages_to_conversation(
        &self,
        workspace_id: &str,
        project_id: &str,
        conversation_id: &str,
        messages: &[NewStoredMessage],
    ) -> Result<Vec<StoredMessageRecord>, StorageError> {
        if messages.is_empty() {
            return Ok(Vec::new());
        }

        let now = now_rfc3339()?;
        let mut tx = self.pool().begin().await?;

        let exists = sqlx::query_scalar!(
            r#"
            SELECT COUNT(*) FROM conversations
            WHERE workspace_id = ?1 AND project_id = ?2 AND id = ?3 AND deleted_at IS NULL
            "#,
            workspace_id,
            project_id,
            conversation_id
        )
        .fetch_one(&mut *tx)
        .await?;
        if exists == 0 {
            tx.rollback().await?;
            return Err(StorageError::Invariant(
                "conversation not found in project".to_owned(),
            ));
        }

        let max_seq: i64 = sqlx::query_scalar!(
            r#"
            SELECT COALESCE(MAX(seq), 0) AS "max_seq!: i64"
            FROM messages
            WHERE conversation_id = ?1
            "#,
            conversation_id
        )
        .fetch_one(&mut *tx)
        .await?;

        let mut inserted = Vec::with_capacity(messages.len());
        let mut next_seq = max_seq;

        for msg in messages {
            next_seq += 1;
            sqlx::query!(
                r#"
                INSERT INTO messages (
                    id, conversation_id, workspace_id, project_id, seq, role,
                    content_json, provider_id, model_id, usage_status,
                    prompt_tokens, completion_tokens, total_tokens,
                    request_record_id, created_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
                "#,
                msg.id,
                conversation_id,
                workspace_id,
                project_id,
                next_seq,
                msg.role,
                msg.content_json,
                msg.provider_id,
                msg.model_id,
                msg.usage_status,
                msg.prompt_tokens,
                msg.completion_tokens,
                msg.total_tokens,
                msg.request_record_id,
                now
            )
            .execute(&mut *tx)
            .await?;

            inserted.push(StoredMessageRecord {
                id: msg.id.clone(),
                conversation_id: conversation_id.to_owned(),
                workspace_id: workspace_id.to_owned(),
                project_id: project_id.to_owned(),
                seq: next_seq,
                role: msg.role.clone(),
                content_json: msg.content_json.clone(),
                provider_id: msg.provider_id.clone(),
                model_id: msg.model_id.clone(),
                usage_status: msg.usage_status.clone(),
                prompt_tokens: msg.prompt_tokens,
                completion_tokens: msg.completion_tokens,
                total_tokens: msg.total_tokens,
                request_record_id: msg.request_record_id.clone(),
                created_at: now.clone(),
            });
        }

        sqlx::query!(
            r#"
            UPDATE conversations
            SET updated_at = ?4
            WHERE workspace_id = ?1 AND project_id = ?2 AND id = ?3
            "#,
            workspace_id,
            project_id,
            conversation_id,
            now
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(inserted)
    }

    pub async fn list_messages_in_conversation(
        &self,
        workspace_id: &str,
        project_id: &str,
        conversation_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<StoredMessageRecord>, StorageError> {
        let clamped_limit = limit.clamp(1, 500);
        let clamped_offset = offset.max(0);
        let rows = sqlx::query!(
            r#"
            SELECT id, conversation_id, workspace_id, project_id, seq, role,
                   content_json, provider_id, model_id, usage_status,
                   prompt_tokens, completion_tokens, total_tokens,
                   request_record_id, created_at
            FROM messages
            WHERE workspace_id = ?1 AND project_id = ?2 AND conversation_id = ?3
            ORDER BY seq ASC
            LIMIT ?4 OFFSET ?5
            "#,
            workspace_id,
            project_id,
            conversation_id,
            clamped_limit,
            clamped_offset
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| StoredMessageRecord {
                id: r.id,
                conversation_id: r.conversation_id,
                workspace_id: r.workspace_id,
                project_id: r.project_id,
                seq: r.seq,
                role: r.role,
                content_json: r.content_json,
                provider_id: r.provider_id,
                model_id: r.model_id,
                usage_status: r.usage_status,
                prompt_tokens: r.prompt_tokens,
                completion_tokens: r.completion_tokens,
                total_tokens: r.total_tokens,
                request_record_id: r.request_record_id,
                created_at: r.created_at,
            })
            .collect())
    }
}
