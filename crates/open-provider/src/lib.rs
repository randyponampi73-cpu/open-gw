//! Provider manifest, registry, isolated adapter trait, canonical message types,
//! model & capability matching, and SSRF protection for OPEN.

pub mod adapter;
pub mod canonical;
pub mod error;
pub mod manifest;
pub mod registry;
pub mod ssrf;

pub use adapter::{
    BoxFuture, ConnectionCheckResult, OAuthTokenResponse, ProviderAdapter, ProviderCredential,
    ProviderStream,
};
pub use canonical::{
    CanonicalCompletionRequest, CanonicalCompletionResponse, CanonicalMessage,
    CanonicalStreamChunk, ContentPart, FinishReason, MessageMeta, MessageRole, TokenUsage,
    UsageStatus, validate_model_capabilities,
};
pub use error::ProviderError;
pub use manifest::{
    AuthMethod, CapabilitySupport, IntegrationStatus, ModelCapabilities, ModelDescriptor,
    OAuthProviderConfig, ProviderManifest, RuntimeStatus,
};
pub use registry::{ProviderRegistry, provider_connection_aad};
pub use ssrf::validate_provider_url;
