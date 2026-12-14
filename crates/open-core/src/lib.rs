//! Core domain types, identifiers, RBAC primitives, and error taxonomy for OPEN (`open-gw`).

pub mod error;
pub mod ids;
pub mod rbac;
pub mod types;

pub use error::{ErrorEnvelope, ErrorKind, OpenError, PublicError};
pub use ids::{
    ApiKeyId, AuditLogId, ConversationId, MessageId, OAuthStateId, ProjectId, ProviderConnectionId,
    ProviderModelId, RequestAttemptId, RequestId, RequestRecordId, RoutingPolicyId, SessionId,
    UsageEventId, UserId, WorkspaceId,
};
pub use rbac::{ActorType, AuditOutcome, Permission, UserRole, WorkspaceRole};
pub use types::{AppMode, DatabaseHealth, HealthResponse, HealthStatus};

/// Product display name.
pub const APP_NAME: &str = "OPEN";

/// Executable binary name (intentionally `open-gw` to avoid colliding with OS `open` commands).
pub const BINARY_NAME: &str = "open-gw";

/// Workspace crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
