use open_core::ErrorKind;
use thiserror::Error;

/// Normalized provider-layer errors aligned with PRD Sections 8.2 and 12.
#[derive(Debug, Error)]
pub enum ProviderError {
    #[error("invalid provider manifest: {0}")]
    InvalidManifest(String),

    #[error("provider '{0}' is not registered")]
    NotFound(String),

    #[error("provider '{provider_id}' is not verified/supported (status: {status})")]
    NotSupported { provider_id: String, status: String },

    #[error("authentication method '{method}' is not supported by provider '{provider_id}'")]
    UnsupportedAuthMethod { provider_id: String, method: String },

    #[error("unsafe or disallowed provider URL: {0}")]
    UnsafeUrl(String),

    #[error("provider authentication failed: {0}")]
    Authentication(String),

    #[error("provider rate limit exceeded: {0}")]
    RateLimit(String),

    #[error("provider quota exhausted: {0}")]
    QuotaExhausted(String),

    #[error("provider temporarily unavailable: {0}")]
    Unavailable(String),

    #[error("provider request timed out: {0}")]
    Timeout(String),

    #[error("provider capability unsupported: {0}")]
    CapabilityUnsupported(String),

    #[error("context length exceeded: {0}")]
    ContextLength(String),

    #[error("provider rejected request due to safety or content policy: {0}")]
    SafetyRefusal(String),

    #[error("provider returned an invalid response: {0}")]
    InvalidResponse(String),

    #[error("invalid request parameter: {0}")]
    InvalidRequest(String),

    #[error("stream interrupted: {0}")]
    StreamInterrupted(String),

    #[error("OAuth protocol error: {0}")]
    OAuth(String),
}

impl ProviderError {
    /// Maps provider error to canonical OPEN public [`ErrorKind`] (PRD Section 12).
    #[must_use]
    pub const fn error_kind(&self) -> ErrorKind {
        match self {
            Self::InvalidManifest(_) => ErrorKind::Configuration,
            Self::NotFound(_) | Self::InvalidRequest(_) | Self::SafetyRefusal(_) => {
                ErrorKind::Validation
            }
            Self::NotSupported { .. }
            | Self::UnsupportedAuthMethod { .. }
            | Self::CapabilityUnsupported(_) => ErrorKind::ProviderCapability,
            Self::UnsafeUrl(_) => ErrorKind::Authorization,
            Self::Authentication(_) => ErrorKind::ProviderAuthentication,
            Self::RateLimit(_) => ErrorKind::ProviderRateLimit,
            Self::QuotaExhausted(_) => ErrorKind::ProviderQuota,
            Self::Unavailable(_) | Self::InvalidResponse(_) => ErrorKind::ProviderUnavailable,
            Self::Timeout(_) => ErrorKind::ProviderTimeout,
            Self::ContextLength(_) => ErrorKind::ContextLength,
            Self::StreamInterrupted(_) => ErrorKind::Streaming,
            Self::OAuth(_) => ErrorKind::OAuth,
        }
    }

    /// Stable public error code string.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidManifest(_) => "provider_manifest_invalid",
            Self::NotFound(_) => "provider_not_found",
            Self::NotSupported { .. } => "provider_not_supported",
            Self::UnsupportedAuthMethod { .. } => "provider_auth_method_unsupported",
            Self::UnsafeUrl(_) => "provider_url_blocked",
            Self::Authentication(_) => "provider_auth_failed",
            Self::RateLimit(_) => "provider_rate_limited",
            Self::QuotaExhausted(_) => "provider_quota_exhausted",
            Self::Unavailable(_) => "provider_unavailable",
            Self::Timeout(_) => "provider_timeout",
            Self::CapabilityUnsupported(_) => "provider_capability_unsupported",
            Self::ContextLength(_) => "context_length_exceeded",
            Self::SafetyRefusal(_) => "provider_safety_refusal",
            Self::InvalidResponse(_) => "provider_invalid_response",
            Self::InvalidRequest(_) => "invalid_request",
            Self::StreamInterrupted(_) => "stream_interrupted",
            Self::OAuth(_) => "oauth_failed",
        }
    }

    /// Returns whether this error is eligible for automatic fallback to another provider
    /// before response bytes are emitted (PRD Section 8.2).
    #[must_use]
    pub const fn is_fallback_eligible(&self) -> bool {
        matches!(
            self,
            Self::RateLimit(_)
                | Self::QuotaExhausted(_)
                | Self::Unavailable(_)
                | Self::Timeout(_)
                | Self::InvalidResponse(_)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_eligibility_matches_prd_section_8_2() {
        assert!(ProviderError::RateLimit("429".into()).is_fallback_eligible());
        assert!(ProviderError::QuotaExhausted("quota".into()).is_fallback_eligible());
        assert!(ProviderError::Unavailable("503".into()).is_fallback_eligible());
        assert!(ProviderError::Timeout("timeout".into()).is_fallback_eligible());

        assert!(!ProviderError::SafetyRefusal("policy".into()).is_fallback_eligible());
        assert!(!ProviderError::Authentication("401".into()).is_fallback_eligible());
        assert!(!ProviderError::InvalidRequest("bad param".into()).is_fallback_eligible());
        assert!(!ProviderError::CapabilityUnsupported("no vision".into()).is_fallback_eligible());
        assert!(!ProviderError::ContextLength("too long".into()).is_fallback_eligible());
    }
}
