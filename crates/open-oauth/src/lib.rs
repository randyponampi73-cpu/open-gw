//! OAuth 2.0 + PKCE (S256) framework and encrypted BYO API key connection lifecycle for OPEN.

pub mod error;
pub mod pkce;
pub mod service;

pub use error::OAuthError;
pub use pkce::{PkcePair, generate_oauth_state, generate_pkce_s256};
pub use service::{OAuthStartResponse, ProviderConnectionService, oauth_state_aad};
