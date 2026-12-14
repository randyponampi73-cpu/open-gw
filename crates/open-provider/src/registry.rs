use std::collections::BTreeMap;
use std::sync::Arc;

use crate::{
    AuthMethod, IntegrationStatus, ModelCapabilities, ProviderAdapter, ProviderError,
    ProviderManifest, RuntimeStatus,
};

/// Canonical AAD context binding encrypted provider credentials to `(workspace_id, provider_id)`.
#[must_use]
pub fn provider_connection_aad(workspace_id: &str, provider_id: &str) -> String {
    format!("provider_conn:{workspace_id}:{provider_id}")
}

/// Built-in provider catalog and isolated adapter registry (PRD Sections 4.3, 4.4, 18 M3).
/// Real provider adapters remain disabled (`Unverified`) until verified against official docs
/// and tested; test suites register deterministic mock adapters explicitly via `register_adapter`.
#[derive(Default, Clone)]
pub struct ProviderRegistry {
    catalog: BTreeMap<String, ProviderManifest>,
    adapters: BTreeMap<String, Arc<dyn ProviderAdapter>>,
}

impl std::fmt::Debug for ProviderRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<&str> = self.catalog.keys().map(String::as_str).collect();
        f.debug_struct("ProviderRegistry")
            .field("providers", &ids)
            .field("active_adapters", &self.adapters.len())
            .finish()
    }
}

impl ProviderRegistry {
    /// Creates an empty registry (used in isolated unit tests).
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Builds the official built-in provider catalog.
    /// Per PRD Sections 18 (M3) & 19.3 (Anti-halusinasi), all real provider entries start as
    /// `Unverified` / `Disabled` with `Unknown` capabilities and no active adapter until
    /// formally verified against official provider documentation.
    #[must_use]
    pub fn built_in_catalog() -> Self {
        let mut reg = Self::empty();
        let entries = [
            ProviderManifest {
                id: "openai".to_owned(),
                name: "OpenAI".to_owned(),
                description: "Built-in catalog slot; real adapter disabled until verified against official documentation.".to_owned(),
                auth_methods: vec![AuthMethod::ApiKey],
                integration_status: IntegrationStatus::Unverified,
                runtime_status: RuntimeStatus::Disabled,
                docs_url: None,
                verified_at: None,
                capabilities: ModelCapabilities::default(),
                supported_models: Vec::new(),
            },
            ProviderManifest {
                id: "anthropic".to_owned(),
                name: "Anthropic".to_owned(),
                description: "Built-in catalog slot; real adapter disabled until verified against official documentation.".to_owned(),
                auth_methods: vec![AuthMethod::ApiKey],
                integration_status: IntegrationStatus::Unverified,
                runtime_status: RuntimeStatus::Disabled,
                docs_url: None,
                verified_at: None,
                capabilities: ModelCapabilities::default(),
                supported_models: Vec::new(),
            },
            ProviderManifest {
                id: "google_gemini".to_owned(),
                name: "Google Gemini".to_owned(),
                description: "Built-in catalog slot; real adapter disabled until verified against official documentation.".to_owned(),
                auth_methods: vec![AuthMethod::ApiKey],
                integration_status: IntegrationStatus::Unverified,
                runtime_status: RuntimeStatus::Disabled,
                docs_url: None,
                verified_at: None,
                capabilities: ModelCapabilities::default(),
                supported_models: Vec::new(),
            },
            ProviderManifest {
                id: "openrouter".to_owned(),
                name: "OpenRouter".to_owned(),
                description: "Built-in catalog slot; real adapter disabled until verified against official documentation.".to_owned(),
                auth_methods: vec![AuthMethod::ApiKey],
                integration_status: IntegrationStatus::Unverified,
                runtime_status: RuntimeStatus::Disabled,
                docs_url: None,
                verified_at: None,
                capabilities: ModelCapabilities::default(),
                supported_models: Vec::new(),
            },
        ];

        for manifest in entries {
            reg.catalog.insert(manifest.id.clone(), manifest);
        }
        reg
    }

    /// Registers a verified or test adapter after enforcing manifest & OAuth URL validation.
    pub fn register_adapter(
        &mut self,
        adapter: Arc<dyn ProviderAdapter>,
    ) -> Result<(), ProviderError> {
        let manifest = adapter.manifest();
        manifest.validate()?;
        if let Some(oauth) = adapter.oauth_config() {
            oauth.validate()?;
        }

        let id = manifest.id.clone();
        self.catalog.insert(id.clone(), manifest.clone());
        self.adapters.insert(id, adapter);
        Ok(())
    }

    /// Returns all manifests in the catalog sorted by `id`.
    #[must_use]
    pub fn list_catalog(&self) -> Vec<&ProviderManifest> {
        self.catalog.values().collect()
    }

    /// Returns only verified (`IntegrationStatus::Supported`) and connectable provider manifests.
    #[must_use]
    pub fn list_verified(&self) -> Vec<&ProviderManifest> {
        self.catalog
            .values()
            .filter(|m| m.is_connectable())
            .collect()
    }

    #[must_use]
    pub fn get_manifest(&self, provider_id: &str) -> Option<&ProviderManifest> {
        self.catalog.get(provider_id)
    }

    /// Resolves an active, verified adapter for `provider_id`.
    /// Rejects unverified, disabled, or unknown providers cleanly.
    pub fn resolve_connectable_adapter(
        &self,
        provider_id: &str,
    ) -> Result<Arc<dyn ProviderAdapter>, ProviderError> {
        let manifest = self
            .catalog
            .get(provider_id)
            .ok_or_else(|| ProviderError::NotFound(provider_id.to_owned()))?;

        if !manifest.is_connectable() {
            return Err(ProviderError::NotSupported {
                provider_id: provider_id.to_owned(),
                status: manifest.integration_status.to_string(),
            });
        }

        self.adapters
            .get(provider_id)
            .cloned()
            .ok_or_else(|| ProviderError::NotSupported {
                provider_id: provider_id.to_owned(),
                status: "adapter_not_enabled".to_owned(),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_catalog_has_zero_unverified_connectable_providers() {
        let reg = ProviderRegistry::built_in_catalog();
        assert!(!reg.list_catalog().is_empty());
        assert!(reg.list_verified().is_empty());
        assert!(matches!(
            reg.resolve_connectable_adapter("openai"),
            Err(ProviderError::NotSupported { .. })
        ));
    }
}
