//! SQLite storage pool, migration runner, health/integrity checks, and repositories for OPEN.

pub mod db;
pub mod error;
pub mod repos;

pub use db::{BackupReport, Database, IntegrityReport, MIGRATOR, ReadonlyDbInspection};
pub use error::StorageError;
pub use repos::{
    ApiKeyRecord, AuditLogRecord, BootstrapParams, ConversationRecord, EncryptedSecretRecord,
    IdempotencyKeyRecord, NewApiKey, NewAuditLog, NewConversation, NewIdempotencyKey,
    NewOAuthState, NewProject, NewRequestAttempt, NewRequestLog, NewSession, NewStoredMessage,
    NewUsageEvent, NewWorkspaceUser, OAuthStateRecord, ProjectRecord, ProviderCatalogRecord,
    ProviderConnectionRecord, ProviderCooldownRecord, ProviderModelRecord, RequestLogRecord,
    RotatedConnectionSecret, RoutingPolicyRecord, SessionRecord, StoredMessageRecord,
    UpsertProviderCatalog, UpsertProviderConnection, UpsertProviderModel, UpsertRoutingPolicy,
    UsageBreakdownRow, UsageSummaryRow, UserRecord, WorkspaceMemberRecord, WorkspaceRecord,
};
