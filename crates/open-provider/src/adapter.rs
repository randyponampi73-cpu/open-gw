use std::future::Future;
use std::pin::Pin;

use futures_core::Stream;
use open_security::SecretString;
use serde::{Deserialize, Serialize};

use crate::{
    CanonicalCompletionRequest, CanonicalCompletionResponse, CanonicalStreamChunk, ModelDescriptor,
    OAuthProviderConfig, ProviderError, ProviderManifest,
};

/// Object-safe boxed async future alias used across isolated [`ProviderAdapter`] implementations.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Streaming completion output yielding normalized [`CanonicalStreamChunk`] items.
pub type ProviderStream =
    Pin<Box<dyn Stream<Item = Result<CanonicalStreamChunk, ProviderError>> + Send>>;

/// Decrypted provider credentials passed transiently into adapter calls (zeroized on drop, never logged).
#[derive(Debug, Clone)]
pub enum ProviderCredential {
    ApiKey(SecretString),
    OAuth {
        access_token: SecretString,
        refresh_token: Option<SecretString>,
    },
}

/// Sanitized result returned by credential verification (`validate_api_key` / `test_connection`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionCheckResult {
    pub ok: bool,
    pub latency_ms: u64,
    pub detail: String,
}

/// Normalized OAuth token exchange / refresh payload returned by an adapter.
#[derive(Debug, Clone)]
pub struct OAuthTokenResponse {
    pub access_token: SecretString,
    pub refresh_token: Option<SecretString>,
    pub expires_in_secs: Option<u64>,
    pub granted_scopes: Vec<String>,
}

/// Isolated provider adapter trait (PRD Section 4.4).
/// Each provider implements this trait independently without coupling to any other adapter.
pub trait ProviderAdapter: Send + Sync {
    /// Static manifest describing the provider, verification status, docs URL, and capabilities.
    fn manifest(&self) -> &ProviderManifest;

    /// Optional OAuth metadata when this provider officially supports third-party OAuth.
    fn oauth_config(&self) -> Option<&OAuthProviderConfig> {
        None
    }

    /// Verifies a supplied credential against the provider without returning or logging secrets.
    fn test_connection<'a>(
        &'a self,
        credential: &'a ProviderCredential,
    ) -> BoxFuture<'a, Result<ConnectionCheckResult, ProviderError>>;

    /// Discovers available models and explicit capability descriptors.
    fn discover_models<'a>(
        &'a self,
        credential: &'a ProviderCredential,
    ) -> BoxFuture<'a, Result<Vec<ModelDescriptor>, ProviderError>>;

    /// Executes a non-streaming canonical completion request.
    fn complete<'a>(
        &'a self,
        credential: &'a ProviderCredential,
        request: &'a CanonicalCompletionRequest,
    ) -> BoxFuture<'a, Result<CanonicalCompletionResponse, ProviderError>>;

    /// Executes a streaming canonical completion request.
    fn stream<'a>(
        &'a self,
        credential: &'a ProviderCredential,
        request: &'a CanonicalCompletionRequest,
    ) -> BoxFuture<'a, Result<ProviderStream, ProviderError>>;

    /// Exchanges an OAuth authorization code + PKCE verifier for tokens (when OAuth is supported).
    fn exchange_oauth_code<'a>(
        &'a self,
        _code: &'a str,
        _pkce_verifier: &'a SecretString,
        _redirect_uri: &'a str,
    ) -> BoxFuture<'a, Result<OAuthTokenResponse, ProviderError>> {
        let provider_id = self.manifest().id.clone();
        Box::pin(async move {
            Err(ProviderError::UnsupportedAuthMethod {
                provider_id,
                method: "oauth".to_owned(),
            })
        })
    }

    /// Refreshes an OAuth access token using a refresh token (when supported).
    fn refresh_oauth_token<'a>(
        &'a self,
        _refresh_token: &'a SecretString,
    ) -> BoxFuture<'a, Result<OAuthTokenResponse, ProviderError>> {
        let provider_id = self.manifest().id.clone();
        Box::pin(async move {
            Err(ProviderError::UnsupportedAuthMethod {
                provider_id,
                method: "oauth_refresh".to_owned(),
            })
        })
    }

    /// Revokes an OAuth token upstream (when supported).
    fn revoke_oauth_token<'a>(
        &'a self,
        _token: &'a SecretString,
    ) -> BoxFuture<'a, Result<(), ProviderError>> {
        Box::pin(async move { Ok(()) })
    }
}
