//! OpenAI-compatible gateway DTOs, request validation, canonical conversion, and SSE chunk helpers.

use open_core::{ErrorKind, OpenError, RequestId};
use open_provider::{
    CanonicalCompletionRequest, CanonicalCompletionResponse, CanonicalMessage,
    CanonicalStreamChunk, ContentPart, FinishReason, MessageMeta, MessageRole, ModelCapabilities,
    TokenUsage, UsageStatus,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// Reserved alias resolved dynamically to an authorized enabled model (PRD Section 10).
pub const ALIAS_OPEN_AUTO: &str = "open-auto";

const MAX_MESSAGES_PER_REQUEST: usize = 512;

/// OpenAI-compatible `GET /v1/models` list envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelsListResponse {
    pub object: String,
    pub data: Vec<ModelObject>,
}

/// OpenAI-compatible model item with transparent OPEN capability metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelObject {
    pub id: String,
    pub object: String,
    pub created: i64,
    pub owned_by: String,
    pub open: OpenModelMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenModelMetadata {
    pub provider_id: String,
    pub model_id: String,
    pub display_name: String,
    pub is_alias: bool,
    pub context_window: Option<i64>,
    pub max_input_tokens: Option<i64>,
    pub max_output_tokens: Option<i64>,
    pub capabilities: ModelCapabilities,
    pub last_verified_at: Option<String>,
}

/// Optional OPEN gateway extensions on `POST /v1/chat/completions` (prepared for M5/M6).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct OpenRequestExtensions {
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub create_conversation: bool,
}

/// OpenAI-compatible `POST /v1/chat/completions` request payload.
#[derive(Debug, Clone, Deserialize)]
pub struct ChatCompletionRequest {
    pub model: String,
    pub messages: Vec<ChatMessageInput>,
    #[serde(default)]
    pub stream: bool,
    pub max_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub tools: Option<Vec<serde_json::Value>>,
    pub response_format: Option<serde_json::Value>,
    #[serde(default)]
    pub open: Option<OpenRequestExtensions>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChatMessageInput {
    pub role: String,
    pub content: Option<MessageContentInput>,
    pub tool_call_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum MessageContentInput {
    Text(String),
    Parts(Vec<ContentPartInput>),
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentPartInput {
    Text { text: String },
    ImageUrl { image_url: ImageUrlInput },
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImageUrlInput {
    pub url: String,
}

impl ChatCompletionRequest {
    /// Validates the OpenAI-compatible request and converts it into a [`CanonicalCompletionRequest`].
    pub fn validate_and_to_canonical(
        &self,
        resolved_model_id: &str,
    ) -> Result<CanonicalCompletionRequest, OpenError> {
        if self.model.trim().is_empty() {
            return Err(
                OpenError::new(ErrorKind::Validation, "Field 'model' cannot be empty")
                    .with_code("invalid_model"),
            );
        }

        if self.messages.is_empty() {
            return Err(OpenError::new(
                ErrorKind::Validation,
                "Field 'messages' must contain at least one message",
            )
            .with_code("empty_messages"));
        }

        if self.messages.len() > MAX_MESSAGES_PER_REQUEST {
            return Err(OpenError::new(
                ErrorKind::Validation,
                format!("Field 'messages' exceeds maximum limit of {MAX_MESSAGES_PER_REQUEST}"),
            )
            .with_code("too_many_messages"));
        }

        if let Some(max_tok) = self.max_tokens
            && max_tok == 0
        {
            return Err(OpenError::new(
                ErrorKind::Validation,
                "Field 'max_tokens' must be greater than 0",
            )
            .with_code("invalid_max_tokens"));
        }

        if let Some(temp) = self.temperature
            && (!temp.is_finite() || !(0.0..=2.0).contains(&temp))
        {
            return Err(OpenError::new(
                ErrorKind::Validation,
                "Field 'temperature' must be between 0.0 and 2.0",
            )
            .with_code("invalid_temperature"));
        }

        let mut canonical_messages = Vec::with_capacity(self.messages.len());
        for (idx, msg) in self.messages.iter().enumerate() {
            let role = parse_role(&msg.role).ok_or_else(|| {
                OpenError::new(
                    ErrorKind::Validation,
                    format!(
                        "Message at index {idx} has unsupported role '{}'; expected system, user, assistant, or tool",
                        msg.role
                    ),
                )
                .with_code("invalid_role")
            })?;

            let parts = match role {
                MessageRole::Tool => {
                    let id = msg
                        .tool_call_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            OpenError::new(
                                ErrorKind::Validation,
                                format!("Tool message at index {idx} requires 'tool_call_id'"),
                            )
                            .with_code("missing_tool_call_id")
                        })?;
                    let content_text = extract_plain_text(msg.content.as_ref());
                    vec![ContentPart::ToolResult {
                        id: id.to_owned(),
                        content: content_text,
                    }]
                }
                _ => convert_content_parts(idx, msg.content.as_ref())?,
            };

            canonical_messages.push(CanonicalMessage {
                role,
                parts,
                meta: MessageMeta::default(),
            });
        }

        let require_tools = self.tools.as_ref().is_some_and(|t| !t.is_empty());
        let require_structured_output = self.response_format.is_some();

        Ok(CanonicalCompletionRequest {
            model_id: resolved_model_id.to_owned(),
            messages: canonical_messages,
            max_tokens: self.max_tokens,
            temperature: self.temperature,
            stream: self.stream,
            require_tools,
            require_structured_output,
        })
    }
}

/// OpenAI-compatible non-streaming `chat.completion` response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionResponse {
    pub id: String,
    pub object: String,
    pub created: i64,
    pub model: String,
    pub choices: Vec<ChatCompletionChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<OpenAiUsage>,
    pub open: OpenResponseMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionChoice {
    pub index: u32,
    pub message: ChatCompletionMessage,
    pub finish_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenAiUsage {
    pub prompt_tokens: Option<u32>,
    pub completion_tokens: Option<u32>,
    pub total_tokens: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenResponseMeta {
    pub provider_id: String,
    pub model_id: String,
    pub usage_status: UsageStatus,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_explanation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_used: Option<bool>,
}

/// OpenAI-compatible SSE `chat.completion.chunk` event payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionChunk {
    pub id: String,
    pub object: String,
    pub created: i64,
    pub model: String,
    pub choices: Vec<ChatCompletionChunkChoice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<OpenAiUsage>,
    pub open: OpenResponseMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionChunkChoice {
    pub index: u32,
    pub delta: ChatCompletionDelta,
    pub finish_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatCompletionDelta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
}

/// Generates a stable OpenAI-compatible completion ID (`chatcmpl-...`).
#[must_use]
pub fn generate_completion_id() -> String {
    format!("chatcmpl-{}", Uuid::new_v4().simple())
}

/// Converts a canonical provider response into an OpenAI-compatible `ChatCompletionResponse`.
/// Never fabricates `0` token counts when `usage.status == UsageStatus::Unknown` (PRD Section 11).
#[must_use]
pub fn from_canonical_response(
    completion_id: String,
    resp: &CanonicalCompletionResponse,
    request_id: &RequestId,
) -> ChatCompletionResponse {
    let text = resp
        .message
        .parts
        .iter()
        .filter_map(|part| match part {
            ContentPart::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("");

    let usage = to_openai_usage(&resp.usage);

    ChatCompletionResponse {
        id: completion_id,
        object: "chat.completion".to_owned(),
        created: OffsetDateTime::now_utc().unix_timestamp(),
        model: format!("{}/{}", resp.provider_id, resp.model_id),
        choices: vec![ChatCompletionChoice {
            index: 0,
            message: ChatCompletionMessage {
                role: "assistant".to_owned(),
                content: text,
            },
            finish_reason: finish_reason_str(resp.finish_reason).to_owned(),
        }],
        usage,
        open: OpenResponseMeta {
            provider_id: resp.provider_id.clone(),
            model_id: resp.model_id.clone(),
            usage_status: resp.usage.status,
            request_id: request_id.as_str().to_owned(),
            conversation_id: None,
            routing_explanation: None,
            fallback_used: None,
        },
    }
}

/// Converts a [`CanonicalStreamChunk`] into an OpenAI-compatible SSE `ChatCompletionChunk`.
#[must_use]
pub fn from_canonical_chunk(
    completion_id: &str,
    created: i64,
    provider_id: &str,
    model_id: &str,
    include_role: bool,
    chunk: &CanonicalStreamChunk,
    request_id: &RequestId,
) -> ChatCompletionChunk {
    let usage = chunk.usage.as_ref().and_then(to_openai_usage);
    let usage_status = chunk
        .usage
        .as_ref()
        .map_or(UsageStatus::Unknown, |u| u.status);

    ChatCompletionChunk {
        id: completion_id.to_owned(),
        object: "chat.completion.chunk".to_owned(),
        created,
        model: format!("{provider_id}/{model_id}"),
        choices: vec![ChatCompletionChunkChoice {
            index: 0,
            delta: ChatCompletionDelta {
                role: include_role.then(|| "assistant".to_owned()),
                content: chunk.delta_text.clone(),
            },
            finish_reason: chunk.finish_reason.map(|r| finish_reason_str(r).to_owned()),
        }],
        usage,
        open: OpenResponseMeta {
            provider_id: provider_id.to_owned(),
            model_id: model_id.to_owned(),
            usage_status,
            request_id: request_id.as_str().to_owned(),
            conversation_id: None,
            routing_explanation: None,
            fallback_used: None,
        },
    }
}

#[must_use]
pub const fn finish_reason_str(reason: FinishReason) -> &'static str {
    match reason {
        FinishReason::Stop => "stop",
        FinishReason::Length => "length",
        FinishReason::ToolCalls => "tool_calls",
        FinishReason::ContentFilter => "content_filter",
        FinishReason::Unknown => "stop",
    }
}

fn to_openai_usage(usage: &TokenUsage) -> Option<OpenAiUsage> {
    if usage.status == UsageStatus::Unknown {
        return None;
    }
    Some(OpenAiUsage {
        prompt_tokens: usage.prompt_tokens,
        completion_tokens: usage.completion_tokens,
        total_tokens: usage.total_tokens,
    })
}

fn parse_role(raw: &str) -> Option<MessageRole> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "system" => Some(MessageRole::System),
        "user" => Some(MessageRole::User),
        "assistant" => Some(MessageRole::Assistant),
        "tool" => Some(MessageRole::Tool),
        _ => None,
    }
}

fn extract_plain_text(content: Option<&MessageContentInput>) -> String {
    match content {
        Some(MessageContentInput::Text(s)) => s.clone(),
        Some(MessageContentInput::Parts(parts)) => parts
            .iter()
            .filter_map(|p| match p {
                ContentPartInput::Text { text } => Some(text.as_str()),
                ContentPartInput::ImageUrl { .. } => None,
            })
            .collect::<Vec<_>>()
            .join("\n"),
        None => String::new(),
    }
}

fn convert_content_parts(
    idx: usize,
    content: Option<&MessageContentInput>,
) -> Result<Vec<ContentPart>, OpenError> {
    match content {
        Some(MessageContentInput::Text(text)) => {
            if text.is_empty() {
                return Err(OpenError::new(
                    ErrorKind::Validation,
                    format!("Message at index {idx} has empty content"),
                )
                .with_code("empty_message_content"));
            }
            Ok(vec![ContentPart::Text { text: text.clone() }])
        }
        Some(MessageContentInput::Parts(parts)) => {
            if parts.is_empty() {
                return Err(OpenError::new(
                    ErrorKind::Validation,
                    format!("Message at index {idx} has empty content parts array"),
                )
                .with_code("empty_message_content"));
            }
            let mut out = Vec::with_capacity(parts.len());
            for part in parts {
                match part {
                    ContentPartInput::Text { text } => {
                        out.push(ContentPart::Text { text: text.clone() });
                    }
                    ContentPartInput::ImageUrl { image_url } => {
                        if image_url.url.trim().is_empty() {
                            return Err(OpenError::new(
                                ErrorKind::Validation,
                                format!("Image part in message {idx} has empty url"),
                            )
                            .with_code("invalid_image_url"));
                        }
                        out.push(ContentPart::Image {
                            data_or_url: image_url.url.clone(),
                            media_type: None,
                        });
                    }
                }
            }
            Ok(out)
        }
        None => Err(OpenError::new(
            ErrorKind::Validation,
            format!("Message at index {idx} is missing 'content'"),
        )
        .with_code("missing_message_content")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_multimodal_openai_request_to_canonical() {
        let raw = serde_json::json!({
            "model": "mock_alpha/mock_alpha-vision",
            "messages": [
                { "role": "system", "content": "Be concise." },
                {
                    "role": "user",
                    "content": [
                        { "type": "text", "text": "Describe this image" },
                        { "type": "image_url", "image_url": { "url": "data:image/png;base64,AAAA" } }
                    ]
                }
            ],
            "temperature": 0.5,
            "max_tokens": 128
        });

        let parsed: Result<ChatCompletionRequest, _> = serde_json::from_value(raw);
        assert!(parsed.is_ok());
        if let Ok(req) = parsed {
            let canonical = req.validate_and_to_canonical("mock_alpha-vision");
            assert!(canonical.is_ok());
            if let Ok(c) = canonical {
                assert_eq!(c.messages.len(), 2);
                assert_eq!(c.messages[1].parts.len(), 2);
                assert!(matches!(c.messages[1].parts[1], ContentPart::Image { .. }));
            }
        }
    }

    #[test]
    fn rejects_empty_messages_and_invalid_temperature() {
        let empty = ChatCompletionRequest {
            model: "open-auto".to_owned(),
            messages: Vec::new(),
            stream: false,
            max_tokens: None,
            temperature: None,
            tools: None,
            response_format: None,
            open: None,
        };
        assert!(empty.validate_and_to_canonical("m1").is_err());

        let bad_temp = ChatCompletionRequest {
            model: "open-auto".to_owned(),
            messages: vec![ChatMessageInput {
                role: "user".to_owned(),
                content: Some(MessageContentInput::Text("hi".to_owned())),
                tool_call_id: None,
            }],
            stream: false,
            max_tokens: None,
            temperature: Some(3.5),
            tools: None,
            response_format: None,
            open: None,
        };
        assert!(bad_temp.validate_and_to_canonical("m1").is_err());
    }

    #[test]
    fn unknown_usage_is_omitted_and_never_serialized_as_zero() {
        let resp = CanonicalCompletionResponse {
            provider_id: "mock".to_owned(),
            model_id: "mock-text".to_owned(),
            message: CanonicalMessage {
                role: MessageRole::Assistant,
                parts: vec![ContentPart::Text {
                    text: "ok".to_owned(),
                }],
                meta: MessageMeta::default(),
            },
            finish_reason: FinishReason::Stop,
            usage: TokenUsage {
                prompt_tokens: None,
                completion_tokens: None,
                total_tokens: None,
                status: UsageStatus::Unknown,
            },
        };
        let req_id = RequestId::from_untrusted_or_generate(Some("req-u1"));
        let dto = from_canonical_response("chatcmpl-1".to_owned(), &resp, &req_id);
        assert!(dto.usage.is_none());
        assert_eq!(dto.open.usage_status, UsageStatus::Unknown);
    }
}
