use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ProviderError;
use crate::ssrf::validate_provider_url;

/// Authorized connection methods per PRD Section 4.1.
/// Cookie extraction, browser profile reading, and undocumented endpoints are strictly forbidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    OAuth,
    ApiKey,
    LocalLoopback,
}

impl AuthMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OAuth => "oauth",
            Self::ApiKey => "api_key",
            Self::LocalLoopback => "local_loopback",
        }
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Official provider verification lifecycle status (PRD Section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationStatus {
    Supported,
    ApprovalRequired,
    NotSupported,
    Unverified,
    TemporarilyUnavailable,
}

impl IntegrationStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::ApprovalRequired => "approval_required",
            Self::NotSupported => "not_supported",
            Self::Unverified => "unverified",
            Self::TemporarilyUnavailable => "temporarily_unavailable",
        }
    }
}

impl fmt::Display for IntegrationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Runtime operational state of a provider adapter (PRD Section 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeStatus {
    Active,
    Disabled,
    Maintenance,
    Degraded,
    Unavailable,
}

impl RuntimeStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Maintenance => "maintenance",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
        }
    }
}

impl fmt::Display for RuntimeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit tri-state capability support (PRD Section 10: NEVER guess from model names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySupport {
    Supported,
    Unsupported,
    #[default]
    Unknown,
}

/// Model capability matrix (PRD Section 10).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModelCapabilities {
    pub streaming: CapabilitySupport,
    pub vision: CapabilitySupport,
    pub tools: CapabilitySupport,
    pub structured_output: CapabilitySupport,
    pub system_message: CapabilitySupport,
    pub multimodal: CapabilitySupport,
}

/// Model descriptor persisted in the Model & Capability Registry (PRD Section 10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelDescriptor {
    pub provider_id: String,
    pub model_id: String,
    pub display_name: String,
    pub context_window: Option<u32>,
    pub max_input_tokens: Option<u32>,
    pub max_output_tokens: Option<u32>,
    pub capabilities: ModelCapabilities,
    pub available: bool,
    pub last_verified_at: Option<String>,
}

/// Official OAuth configuration declared by a verified provider adapter (PRD Section 7.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthProviderConfig {
    pub authorization_url: String,
    pub token_url: String,
    pub revocation_url: Option<String>,
    pub client_id: String,
    pub registered_redirect_uri: String,
    pub default_scopes: Vec<String>,
    pub pkce_required: bool,
    pub supports_refresh: bool,
}

impl OAuthProviderConfig {
    pub fn validate(&self) -> Result<(), ProviderError> {
        validate_provider_url(&self.authorization_url, false)?;
        validate_provider_url(&self.token_url, false)?;
        if let Some(ref revoke) = self.revocation_url {
            validate_provider_url(revoke, false)?;
        }
        if self.client_id.trim().is_empty() {
            return Err(ProviderError::InvalidManifest(
                "OAuth client_id cannot be empty".to_owned(),
            ));
        }
        if self.registered_redirect_uri.trim().is_empty() {
            return Err(ProviderError::InvalidManifest(
                "OAuth registered_redirect_uri cannot be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Official provider manifest (PRD Section 4.3).
/// Enforces that `IntegrationStatus::Supported` is ONLY valid when `docs_url` and `verified_at` are set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderManifest {
    pub id: String,
    pub name: String,
    pub description: String,
    pub auth_methods: Vec<AuthMethod>,
    pub integration_status: IntegrationStatus,
    pub runtime_status: RuntimeStatus,
    pub docs_url: Option<String>,
    pub verified_at: Option<String>,
    pub capabilities: ModelCapabilities,
    pub supported_models: Vec<ModelDescriptor>,
}

impl ProviderManifest {
    /// Validates PRD Section 4.3 manifest invariants.
    pub fn validate(&self) -> Result<(), ProviderError> {
        if self.id.trim().is_empty()
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
        {
            return Err(ProviderError::InvalidManifest(format!(
                "invalid provider id '{}'",
                self.id
            )));
        }

        if self.name.trim().is_empty() {
            return Err(ProviderError::InvalidManifest(format!(
                "provider '{}' must have a non-empty name",
                self.id
            )));
        }

        if self.integration_status == IntegrationStatus::Supported {
            let docs = self
                .docs_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProviderError::InvalidManifest(format!(
                        "provider '{}' cannot be SUPPORTED without an official docs_url",
                        self.id
                    ))
                })?;
            validate_provider_url(docs, false)?;

            if self
                .verified_at
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                return Err(ProviderError::InvalidManifest(format!(
                    "provider '{}' cannot be SUPPORTED without verified_at timestamp",
                    self.id
                )));
            }
        }

        Ok(())
    }

    #[must_use]
    pub fn supports_auth_method(&self, method: AuthMethod) -> bool {
        self.auth_methods.contains(&method)
    }

    #[must_use]
    pub fn is_connectable(&self) -> bool {
        self.integration_status == IntegrationStatus::Supported
            && matches!(
                self.runtime_status,
                RuntimeStatus::Active | RuntimeStatus::Degraded
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_supported_manifest_without_docs_url_or_verified_at() {
        let missing_docs = ProviderManifest {
            id: "demo".to_owned(),
            name: "Demo".to_owned(),
            description: "Demo provider".to_owned(),
            auth_methods: vec![AuthMethod::ApiKey],
            integration_status: IntegrationStatus::Supported,
            runtime_status: RuntimeStatus::Active,
            docs_url: None,
            verified_at: Some("2026-12-14T00:00:00Z".to_owned()),
            capabilities: ModelCapabilities::default(),
            supported_models: Vec::new(),
        };
        assert!(matches!(
            missing_docs.validate(),
            Err(ProviderError::InvalidManifest(_))
        ));

        let missing_verified = ProviderManifest {
            docs_url: Some("https://docs.example.com/api".to_owned()),
            verified_at: None,
            ..missing_docs
        };
        assert!(matches!(
            missing_verified.validate(),
            Err(ProviderError::InvalidManifest(_))
        ));
    }

    #[test]
    fn accepts_unverified_catalog_entry_without_docs_or_verified_at() {
        let unverified = ProviderManifest {
            id: "openai".to_owned(),
            name: "OpenAI".to_owned(),
            description: "Pending official verification".to_owned(),
            auth_methods: vec![AuthMethod::ApiKey],
            integration_status: IntegrationStatus::Unverified,
            runtime_status: RuntimeStatus::Disabled,
            docs_url: None,
            verified_at: None,
            capabilities: ModelCapabilities::default(),
            supported_models: Vec::new(),
        };
        assert!(unverified.validate().is_ok());
        assert!(!unverified.is_connectable());
    }
}
