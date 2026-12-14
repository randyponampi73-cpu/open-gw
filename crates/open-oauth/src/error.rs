use open_provider::ProviderError;
use open_security::SecurityError;
use open_storage::StorageError;
use thiserror::Error;

/// Structured OAuth & provider connection errors (never includes raw tokens, state, or PKCE verifiers).
#[derive(Debug, Error)]
pub enum OAuthError {
    #[error("provider error: {0}")]
    Provider(#[from] ProviderError),

    #[error("security error: {0}")]
    Security(#[from] SecurityError),

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),

    #[error("invalid OAuth redirect_uri: must exactly match the registered redirect URI")]
    RedirectUriMismatch,

    #[error("invalid, mismatched, or already consumed OAuth state")]
    InvalidOrReplayedState,

    #[error("OAuth state has expired; restart the connection flow")]
    StateExpired,

    #[error("OAuth state does not belong to the authenticated workspace or user")]
    StateOwnerMismatch,

    #[error("OAuth callback is missing authorization code")]
    MissingAuthorizationCode,

    #[error("provider connection '{0}' not found in workspace")]
    ConnectionNotFound(String),

    #[error("provider connection is not active (status: {0})")]
    ConnectionInactive(String),

    #[error("refresh token is not available for this provider connection")]
    MissingRefreshToken,

    #[error("validation error: {0}")]
    Validation(String),
}
