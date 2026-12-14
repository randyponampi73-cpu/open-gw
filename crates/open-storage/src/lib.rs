//! SQLite storage pool, migration runner, health/integrity checks, and repositories for OPEN.

pub mod db;
pub mod error;
pub mod repos;

pub use db::{Database, IntegrityReport, MIGRATOR, ReadonlyDbInspection};
pub use error::StorageError;
pub use repos::{
    ApiKeyRecord, AuditLogRecord, BootstrapParams, EncryptedSecretRecord, NewApiKey, NewAuditLog,
    NewOAuthState, NewProject, NewRequestAttempt, NewRequestLog, NewSession, NewUsageEvent,
    NewWorkspaceUser, OAuthStateRecord, ProjectRecord, ProviderCatalogRecord,
    ProviderConnectionRecord, ProviderModelRecord, RequestLogRecord, RotatedConnectionSecret,
    SessionRecord, UpsertProviderCatalog, UpsertProviderConnection, UpsertProviderModel,
    UsageBreakdownRow, UsageSummaryRow, UserRecord, WorkspaceMemberRecord, WorkspaceRecord,
};
