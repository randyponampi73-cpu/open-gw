use serde::{Deserialize, Serialize};

use crate::{CapabilitySupport, ModelDescriptor, ProviderError};

/// Canonical message role (PRD Section 9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageRole {
    System,
    User,
    Assistant,
    Tool,
}

/// Canonical structured message content part (PRD Section 9.2).
/// Adapters MUST return a capability error rather than silently dropping unsupported parts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentPart {
    Text {
        text: String,
    },
    Image {
        data_or_url: String,
        media_type: Option<String>,
    },
    ToolCall {
        id: String,
        name: String,
        arguments: String,
    },
    ToolResult {
        id: String,
        content: String,
    },
}

/// Provenance and usage classification metadata per canonical message (PRD Sections 9.2 & 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageStatus {
    Reported,
    Estimated,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MessageMeta {
    pub provider_id: Option<String>,
    pub model_id: Option<String>,
    pub usage_status: UsageStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalMessage {
    pub role: MessageRole,
    pub parts: Vec<ContentPart>,
    #[serde(default)]
    pub meta: MessageMeta,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt_tokens: Option<u32>,
    pub completion_tokens: Option<u32>,
    pub total_tokens: Option<u32>,
    pub status: UsageStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    Length,
    ToolCalls,
    ContentFilter,
    Unknown,
}

/// Normalized completion request passed to any isolated [`crate::ProviderAdapter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalCompletionRequest {
    pub model_id: String,
    pub messages: Vec<CanonicalMessage>,
    pub max_tokens: Option<u32>,
    pub temperature: Option<f32>,
    pub stream: bool,
    pub require_tools: bool,
    pub require_structured_output: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalCompletionResponse {
    pub provider_id: String,
    pub model_id: String,
    pub message: CanonicalMessage,
    pub finish_reason: FinishReason,
    pub usage: TokenUsage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalStreamChunk {
    pub delta_text: Option<String>,
    pub finish_reason: Option<FinishReason>,
    pub usage: Option<TokenUsage>,
}

/// Verifies that `model` explicitly supports every capability required by `req` (PRD Sections 8.2, 9.2, 10).
/// Never guesses capabilities from model names and never silently drops unsupported content parts.
pub fn validate_model_capabilities(
    model: &ModelDescriptor,
    req: &CanonicalCompletionRequest,
) -> Result<(), ProviderError> {
    if req.stream && model.capabilities.streaming != CapabilitySupport::Supported {
        return Err(ProviderError::CapabilityUnsupported(format!(
            "model '{}' does not support streaming (status: {:?})",
            model.model_id, model.capabilities.streaming
        )));
    }

    let has_system = req.messages.iter().any(|m| m.role == MessageRole::System);
    if has_system && model.capabilities.system_message == CapabilitySupport::Unsupported {
        return Err(ProviderError::CapabilityUnsupported(format!(
            "model '{}' does not support system messages",
            model.model_id
        )));
    }

    let has_image = req.messages.iter().any(|m| {
        m.parts
            .iter()
            .any(|p| matches!(p, ContentPart::Image { .. }))
    });
    if has_image && model.capabilities.vision != CapabilitySupport::Supported {
        return Err(ProviderError::CapabilityUnsupported(format!(
            "model '{}' does not support vision/image inputs (status: {:?})",
            model.model_id, model.capabilities.vision
        )));
    }

    let has_tool_parts = req.require_tools
        || req.messages.iter().any(|m| {
            m.role == MessageRole::Tool
                || m.parts.iter().any(|p| {
                    matches!(
                        p,
                        ContentPart::ToolCall { .. } | ContentPart::ToolResult { .. }
                    )
                })
        });
    if has_tool_parts && model.capabilities.tools != CapabilitySupport::Supported {
        return Err(ProviderError::CapabilityUnsupported(format!(
            "model '{}' does not support tool calls (status: {:?})",
            model.model_id, model.capabilities.tools
        )));
    }

    if req.require_structured_output
        && model.capabilities.structured_output != CapabilitySupport::Supported
    {
        return Err(ProviderError::CapabilityUnsupported(format!(
            "model '{}' does not support structured output (status: {:?})",
            model.model_id, model.capabilities.structured_output
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::ModelCapabilities;

    use super::*;

    fn text_only_model() -> ModelDescriptor {
        ModelDescriptor {
            provider_id: "mock".to_owned(),
            model_id: "mock-text".to_owned(),
            display_name: "Mock Text".to_owned(),
            context_window: Some(8192),
            max_input_tokens: Some(6144),
            max_output_tokens: Some(2048),
            capabilities: ModelCapabilities {
                streaming: CapabilitySupport::Supported,
                vision: CapabilitySupport::Unsupported,
                tools: CapabilitySupport::Unknown,
                structured_output: CapabilitySupport::Unsupported,
                system_message: CapabilitySupport::Supported,
                multimodal: CapabilitySupport::Unsupported,
            },
            available: true,
            last_verified_at: Some("2026-12-14T00:00:00Z".to_owned()),
        }
    }

    #[test]
    fn blocks_image_part_on_non_vision_model() {
        let req = CanonicalCompletionRequest {
            model_id: "mock-text".to_owned(),
            messages: vec![CanonicalMessage {
                role: MessageRole::User,
                parts: vec![ContentPart::Image {
                    data_or_url: "data:image/png;base64,AAAA".to_owned(),
                    media_type: Some("image/png".to_owned()),
                }],
                meta: MessageMeta::default(),
            }],
            max_tokens: None,
            temperature: None,
            stream: false,
            require_tools: false,
            require_structured_output: false,
        };
        assert!(matches!(
            validate_model_capabilities(&text_only_model(), &req),
            Err(ProviderError::CapabilityUnsupported(_))
        ));
    }

    #[test]
    fn blocks_tools_when_capability_is_unknown() {
        let req = CanonicalCompletionRequest {
            model_id: "mock-text".to_owned(),
            messages: vec![CanonicalMessage {
                role: MessageRole::User,
                parts: vec![ContentPart::Text {
                    text: "call weather tool".to_owned(),
                }],
                meta: MessageMeta::default(),
            }],
            max_tokens: None,
            temperature: None,
            stream: false,
            require_tools: true,
            require_structured_output: false,
        };
        assert!(matches!(
            validate_model_capabilities(&text_only_model(), &req),
            Err(ProviderError::CapabilityUnsupported(_))
        ));
    }
}
