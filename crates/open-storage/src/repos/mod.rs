//! Compile-time checked SQLx repositories enforcing `workspace_id` and `project_id` boundaries.

pub mod auth;
pub mod conversations;
pub mod identity;
pub mod providers;
pub mod routing;
pub mod security;
pub mod usage;

pub use auth::{ApiKeyRecord, NewApiKey, NewSession, SessionRecord};
pub use conversations::{
    ConversationRecord, NewConversation, NewStoredMessage, StoredMessageRecord,
};
pub use identity::{
    BootstrapParams, NewProject, NewWorkspaceUser, ProjectRecord, UserRecord,
    WorkspaceMemberRecord, WorkspaceRecord,
};
pub use providers::{
    NewOAuthState, OAuthStateRecord, ProviderCatalogRecord, ProviderConnectionRecord,
    ProviderModelRecord, RotatedConnectionSecret, UpsertProviderCatalog, UpsertProviderConnection,
    UpsertProviderModel,
};
pub use routing::{
    IdempotencyKeyRecord, NewIdempotencyKey, ProviderCooldownRecord, RoutingPolicyRecord,
    UpsertRoutingPolicy,
};
pub use security::{AuditLogRecord, EncryptedSecretRecord, NewAuditLog};
pub use usage::{
    NewRequestAttempt, NewRequestLog, NewUsageEvent, RequestLogRecord, UsageBreakdownRow,
    UsageSummaryRow,
};
