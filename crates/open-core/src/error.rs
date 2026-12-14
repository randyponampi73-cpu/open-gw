use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::RequestId;

/// Canonical OPEN error taxonomy defined in PRD Section 12.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Authentication,
    Authorization,
    Validation,
    Configuration,
    Database,
    OAuth,
    ProviderAuthentication,
    ProviderRateLimit,
    ProviderQuota,
    ProviderUnavailable,
    ProviderTimeout,
    ProviderCapability,
    ContextLength,
    Streaming,
    Internal,
}

impl ErrorKind {
    /// Stable public `error.type` value.
    #[must_use]
    pub const fn as_type_str(self) -> &'static str {
        match self {
            Self::Authentication => "authentication_error",
            Self::Authorization => "authorization_error",
            Self::Validation => "validation_error",
            Self::Configuration => "configuration_error",
            Self::Database => "database_error",
            Self::OAuth => "oauth_error",
            Self::ProviderAuthentication => "provider_authentication_error",
            Self::ProviderRateLimit => "provider_rate_limit_error",
            Self::ProviderQuota => "provider_quota_error",
            Self::ProviderUnavailable => "provider_unavailable_error",
            Self::ProviderTimeout => "provider_timeout_error",
            Self::ProviderCapability => "provider_capability_error",
            Self::ContextLength => "context_length_error",
            Self::Streaming => "streaming_error",
            Self::Internal => "internal_error",
        }
    }

    /// Default stable public `error.code` value.
    #[must_use]
    pub const fn default_code(self) -> &'static str {
        match self {
            Self::Authentication => "authentication_failed",
            Self::Authorization => "forbidden",
            Self::Validation => "invalid_request",
            Self::Configuration => "configuration_invalid",
            Self::Database => "storage_unavailable",
            Self::OAuth => "oauth_failed",
            Self::ProviderAuthentication => "provider_auth_failed",
            Self::ProviderRateLimit => "provider_rate_limited",
            Self::ProviderQuota => "provider_quota_exhausted",
            Self::ProviderUnavailable => "provider_unavailable",
            Self::ProviderTimeout => "provider_timeout",
            Self::ProviderCapability => "provider_capability_unsupported",
            Self::ContextLength => "context_length_exceeded",
            Self::Streaming => "stream_interrupted",
            Self::Internal => "internal_error",
        }
    }

    /// Recommended HTTP status code for this error class.
    #[must_use]
    pub const fn http_status_code(self) -> u16 {
        match self {
            Self::Authentication => 401,
            Self::Authorization => 403,
            Self::Validation | Self::ContextLength => 400,
            Self::ProviderCapability => 422,
            Self::ProviderRateLimit | Self::ProviderQuota => 429,
            Self::ProviderAuthentication | Self::OAuth => 502,
            Self::Database | Self::ProviderUnavailable => 503,
            Self::ProviderTimeout => 504,
            Self::Configuration | Self::Streaming | Self::Internal => 500,
        }
    }
}

/// Public error body serialized inside [`ErrorEnvelope`].
/// Must never include secrets, internal filesystem paths, SQL details, or stack traces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicError {
    pub message: String,
    #[serde(rename = "type")]
    pub error_type: String,
    pub code: String,
    pub request_id: String,
}

/// Standardized HTTP API error envelope:
/// `{ "error": { "message", "type", "code", "request_id" } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub error: PublicError,
}

impl ErrorEnvelope {
    #[must_use]
    pub fn new(
        kind: ErrorKind,
        code: impl Into<String>,
        message: impl Into<String>,
        request_id: &RequestId,
    ) -> Self {
        Self {
            error: PublicError {
                message: message.into(),
                error_type: kind.as_type_str().to_owned(),
                code: code.into(),
                request_id: request_id.as_str().to_owned(),
            },
        }
    }
}

/// Structured domain error that separates safe public messaging from internal diagnostic details.
#[derive(Debug, Error)]
#[error("{kind:?} ({code}): {public_message}")]
pub struct OpenError {
    pub kind: ErrorKind,
    pub code: String,
    pub public_message: String,
    pub internal_detail: Option<String>,
}

impl OpenError {
    #[must_use]
    pub fn new(kind: ErrorKind, public_message: impl Into<String>) -> Self {
        Self {
            kind,
            code: kind.default_code().to_owned(),
            public_message: public_message.into(),
            internal_detail: None,
        }
    }

    #[must_use]
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = code.into();
        self
    }

    #[must_use]
    pub fn with_internal_detail(mut self, detail: impl Into<String>) -> Self {
        self.internal_detail = Some(detail.into());
        self
    }

    /// Converts this error into a sanitized HTTP [`ErrorEnvelope`].
    #[must_use]
    pub fn to_envelope(&self, request_id: &RequestId) -> ErrorEnvelope {
        ErrorEnvelope::new(
            self.kind,
            self.code.clone(),
            self.public_message.clone(),
            request_id,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_excludes_internal_detail() {
        let req_id = RequestId::from_untrusted_or_generate(Some("req-test-1"));
        let err = OpenError::new(ErrorKind::Database, "Storage is temporarily unavailable")
            .with_internal_detail("sqlite path /secret/private/open.db locked");

        let envelope = err.to_envelope(&req_id);
        let serialized = serde_json::to_string(&envelope);
        assert!(serialized.is_ok());

        let json = serialized.unwrap_or_default();
        assert!(json.contains("\"type\":\"database_error\""));
        assert!(json.contains("\"code\":\"storage_unavailable\""));
        assert!(json.contains("\"request_id\":\"req-test-1\""));
        assert!(!json.contains("/secret/private/open.db"));
    }

    #[test]
    fn taxonomy_status_codes_are_mapped() {
        assert_eq!(ErrorKind::Authentication.http_status_code(), 401);
        assert_eq!(ErrorKind::Authorization.http_status_code(), 403);
        assert_eq!(ErrorKind::Validation.http_status_code(), 400);
        assert_eq!(ErrorKind::ProviderRateLimit.http_status_code(), 429);
        assert_eq!(ErrorKind::Database.http_status_code(), 503);
        assert_eq!(ErrorKind::ProviderTimeout.http_status_code(), 504);
    }
}
