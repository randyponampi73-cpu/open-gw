//! Compile-time checked SQLx repositories enforcing `workspace_id` and `project_id` boundaries.

pub mod auth;
pub mod identity;
pub mod providers;
pub mod security;

pub use auth::{ApiKeyRecord, NewApiKey, NewSession, SessionRecord};
pub use identity::{
    BootstrapParams, NewProject, NewWorkspaceUser, ProjectRecord, UserRecord,
    WorkspaceMemberRecord, WorkspaceRecord,
};
pub use providers::{
    NewOAuthState, OAuthStateRecord, ProviderCatalogRecord, ProviderConnectionRecord,
    ProviderModelRecord, RotatedConnectionSecret, UpsertProviderCatalog, UpsertProviderConnection,
    UpsertProviderModel,
};
pub use security::{AuditLogRecord, EncryptedSecretRecord, NewAuditLog};
