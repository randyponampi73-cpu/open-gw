//! Session authentication, CSRF verification, OPEN API key authentication,
//! and strict workspace/project RBAC authorization for OPEN.

use open_core::{
    ActorType, ApiKeyId, AuditLogId, AuditOutcome, Permission, SessionId, UserRole, WorkspaceRole,
};
use open_security::{
    SecretString, SecurityError, generate_api_key, generate_csrf_token, generate_session_token,
    hash_token_sha256, parse_api_key, verify_password, verify_token_sha256,
};
use open_storage::{
    ApiKeyRecord, Database, NewApiKey, NewAuditLog, NewSession, StorageError, UserRecord,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

pub const DEFAULT_API_KEY_SCOPES: &[&str] = &[
    "gateway:chat",
    "models:read",
    "conversations:rw",
    "usage:read",
];

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("invalid username or password")]
    InvalidCredentials,

    #[error("authentication required or session invalid")]
    Unauthenticated,

    #[error("session expired")]
    SessionExpired,

    #[error("session revoked")]
    SessionRevoked,

    #[error("missing or invalid CSRF token")]
    InvalidCsrf,

    #[error("invalid, revoked, or expired API key")]
    InvalidApiKey,

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("security error: {0}")]
    Security(#[from] SecurityError),

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
}

/// Authenticated dashboard user session principal.
#[derive(Debug, Clone)]
pub struct SessionPrincipal {
    pub session_id: String,
    pub user: UserRecord,
    pub user_role: UserRole,
    pub default_workspace_id: String,
    pub csrf_token_hash: String,
    pub expires_at: String,
}

/// Returned once on successful login; `session_token` goes into `HttpOnly` cookie and `csrf_token`
/// is returned to the dashboard client for `X-CSRF-Token`.
#[derive(Debug)]
pub struct LoginOutcome {
    pub session_id: String,
    pub session_token: SecretString,
    pub csrf_token: SecretString,
    pub expires_at: String,
    pub user: UserRecord,
    pub workspace_id: String,
}

/// Authenticated OPEN API key principal strictly bound to one workspace and one project.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiKeyPrincipal {
    pub key_id: String,
    pub lookup_id: String,
    pub name: String,
    pub workspace_id: String,
    pub project_id: String,
    pub scopes: Vec<String>,
}

impl ApiKeyPrincipal {
    #[must_use]
    pub fn has_scope(&self, required: &str) -> bool {
        self.scopes
            .iter()
            .any(|s| s == required || s == "*" || s == "all")
    }
}

/// One-time creation payload returned when minting a new OPEN API key.
/// `plaintext_key` MUST only be returned once and never logged.
#[derive(Debug)]
pub struct CreatedApiKey {
    pub record: ApiKeyRecord,
    pub plaintext_key: SecretString,
}

/// Authentication and authorization service backed by SQLite storage.
pub struct AuthService;

impl AuthService {
    /// Authenticates a user with Argon2id, issues hashed session & CSRF tokens, and logs an audit entry.
    pub async fn login_with_password(
        db: &Database,
        username: &str,
        password: &str,
        session_ttl_hours: u64,
        user_agent: Option<String>,
        ip_addr: Option<String>,
        request_id: Option<String>,
    ) -> Result<LoginOutcome, AuthError> {
        let normalized = username.trim().to_ascii_lowercase();
        let Some(user) = db.find_user_by_username(&normalized).await? else {
            let _ = db
                .append_audit_log(&NewAuditLog {
                    id: AuditLogId::generate().as_str().to_owned(),
                    workspace_id: None,
                    project_id: None,
                    actor_type: ActorType::Anonymous.as_str().to_owned(),
                    actor_id: None,
                    action: "auth.login".to_owned(),
                    resource_type: "session".to_owned(),
                    resource_id: None,
                    outcome: AuditOutcome::Denied.as_str().to_owned(),
                    request_id,
                    ip_addr,
                    detail_json: "{\"reason\":\"invalid_credentials\"}".to_owned(),
                })
                .await;
            return Err(AuthError::InvalidCredentials);
        };

        if !user.is_active || !verify_password(password, &user.password_hash) {
            let _ = db
                .append_audit_log(&NewAuditLog {
                    id: AuditLogId::generate().as_str().to_owned(),
                    workspace_id: None,
                    project_id: None,
                    actor_type: ActorType::User.as_str().to_owned(),
                    actor_id: Some(user.id.clone()),
                    action: "auth.login".to_owned(),
                    resource_type: "session".to_owned(),
                    resource_id: None,
                    outcome: AuditOutcome::Denied.as_str().to_owned(),
                    request_id,
                    ip_addr,
                    detail_json: "{\"reason\":\"invalid_credentials_or_inactive\"}".to_owned(),
                })
                .await;
            return Err(AuthError::InvalidCredentials);
        }

        let workspaces = db.list_user_workspaces(&user.id).await?;
        let primary_workspace_id =
            workspaces
                .first()
                .map(|(w, _)| w.id.clone())
                .ok_or_else(|| {
                    AuthError::Forbidden("user does not belong to any workspace".to_owned())
                })?;

        let session_token = generate_session_token()?;
        let csrf_token = generate_csrf_token()?;
        let token_hash = hash_token_sha256(session_token.expose_secret());
        let csrf_token_hash = hash_token_sha256(csrf_token.expose_secret());

        let ttl_secs = i64::try_from(session_ttl_hours.saturating_mul(3600)).unwrap_or(86_400);
        let expires_at = (OffsetDateTime::now_utc() + Duration::seconds(ttl_secs))
            .format(&Rfc3339)
            .map_err(|err| AuthError::Validation(format!("failed to compute expiry: {err}")))?;

        let session_id = SessionId::generate().as_str().to_owned();
        db.create_session(&NewSession {
            id: session_id.clone(),
            user_id: user.id.clone(),
            token_hash,
            csrf_token_hash,
            expires_at: expires_at.clone(),
            user_agent,
            ip_addr: ip_addr.clone(),
        })
        .await?;

        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(primary_workspace_id.clone()),
            project_id: None,
            actor_type: ActorType::User.as_str().to_owned(),
            actor_id: Some(user.id.clone()),
            action: "auth.login".to_owned(),
            resource_type: "session".to_owned(),
            resource_id: Some(session_id.clone()),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id,
            ip_addr,
            detail_json: "{}".to_owned(),
        })
        .await?;

        Ok(LoginOutcome {
            session_id,
            session_token,
            csrf_token,
            expires_at,
            user,
            workspace_id: primary_workspace_id,
        })
    }

    /// Validates a raw session cookie token against its hashed DB record, expiry, revocation, and user status.
    pub async fn authenticate_session(
        db: &Database,
        raw_session_token: &str,
    ) -> Result<SessionPrincipal, AuthError> {
        let trimmed = raw_session_token.trim();
        if trimmed.is_empty() {
            return Err(AuthError::Unauthenticated);
        }

        let token_hash = hash_token_sha256(trimmed);
        let session = db
            .find_session_by_token_hash(&token_hash)
            .await?
            .ok_or(AuthError::Unauthenticated)?;

        if session.revoked_at.is_some() {
            return Err(AuthError::SessionRevoked);
        }

        if is_expired(&session.expires_at)? {
            return Err(AuthError::SessionExpired);
        }

        let user = db
            .find_user_by_id(&session.user_id)
            .await?
            .ok_or(AuthError::Unauthenticated)?;

        if !user.is_active {
            return Err(AuthError::Unauthenticated);
        }

        let user_role = user
            .role
            .parse::<UserRole>()
            .map_err(|_| AuthError::Unauthenticated)?;

        let workspaces = db.list_user_workspaces(&user.id).await?;
        let default_workspace_id = workspaces
            .first()
            .map(|(w, _)| w.id.clone())
            .ok_or_else(|| AuthError::Forbidden("no workspace membership".to_owned()))?;

        let _ = db.touch_session_last_seen(&session.id).await;

        Ok(SessionPrincipal {
            session_id: session.id,
            user,
            user_role,
            default_workspace_id,
            csrf_token_hash: session.csrf_token_hash,
            expires_at: session.expires_at,
        })
    }

    /// Verifies the `X-CSRF-Token` header in constant time against the session's stored CSRF hash.
    pub fn verify_csrf(
        principal: &SessionPrincipal,
        candidate_csrf: Option<&str>,
    ) -> Result<(), AuthError> {
        let Some(token) = candidate_csrf.map(str::trim).filter(|s| !s.is_empty()) else {
            return Err(AuthError::InvalidCsrf);
        };
        if !verify_token_sha256(token, &principal.csrf_token_hash) {
            return Err(AuthError::InvalidCsrf);
        }
        Ok(())
    }

    /// Revokes an active session and appends an audit event.
    pub async fn logout_session(
        db: &Database,
        principal: &SessionPrincipal,
        request_id: Option<String>,
        ip_addr: Option<String>,
    ) -> Result<(), AuthError> {
        db.revoke_session(&principal.session_id).await?;
        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(principal.default_workspace_id.clone()),
            project_id: None,
            actor_type: ActorType::User.as_str().to_owned(),
            actor_id: Some(principal.user.id.clone()),
            action: "auth.logout".to_owned(),
            resource_type: "session".to_owned(),
            resource_id: Some(principal.session_id.clone()),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id,
            ip_addr,
            detail_json: "{}".to_owned(),
        })
        .await?;
        Ok(())
    }

    /// Verifies identity, workspace membership, and RBAC permission for a dashboard session.
    pub async fn authorize_workspace_action(
        db: &Database,
        principal: &SessionPrincipal,
        target_workspace_id: &str,
        permission: Permission,
    ) -> Result<(), AuthError> {
        if !principal.user.is_active {
            return Err(AuthError::Unauthenticated);
        }

        let membership = db
            .find_workspace_membership(target_workspace_id, &principal.user.id)
            .await?
            .ok_or_else(|| {
                AuthError::Forbidden("caller is not a member of target workspace".to_owned())
            })?;

        let ws_role = membership
            .role
            .parse::<WorkspaceRole>()
            .map_err(|_| AuthError::Forbidden("invalid workspace membership role".to_owned()))?;

        if !role_grants_permission(principal.user_role, ws_role, permission) {
            return Err(AuthError::Forbidden(format!(
                "missing required permission '{}'",
                permission.as_str()
            )));
        }

        Ok(())
    }

    /// Mints a new OPEN API key (`sk-open-<lookup_id>_<secret>`) strictly scoped to `(workspace_id, project_id)`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_api_key(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        created_by_user_id: Option<&str>,
        name: &str,
        scopes: &[String],
        expires_in_days: Option<u64>,
        request_id: Option<String>,
        ip_addr: Option<String>,
    ) -> Result<CreatedApiKey, AuthError> {
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.chars().count() > 120 {
            return Err(AuthError::Validation(
                "API key name must be between 1 and 120 characters".to_owned(),
            ));
        }

        // Verify project belongs strictly to target workspace.
        let project = db
            .find_project_in_workspace(workspace_id, project_id)
            .await?
            .ok_or_else(|| AuthError::NotFound(format!("project '{project_id}'")))?;

        let effective_scopes: Vec<String> = if scopes.is_empty() {
            DEFAULT_API_KEY_SCOPES
                .iter()
                .map(|s| (*s).to_owned())
                .collect()
        } else {
            validate_scopes(scopes)?
        };
        let scopes_json = serde_json::to_string(&effective_scopes)
            .map_err(|err| AuthError::Validation(format!("invalid scopes: {err}")))?;

        let expires_at = match expires_in_days {
            Some(0) => {
                return Err(AuthError::Validation(
                    "expires_in_days must be at least 1".to_owned(),
                ));
            }
            Some(days) => {
                let secs = i64::try_from(days.saturating_mul(86_400)).unwrap_or(i64::MAX / 2);
                let dt = OffsetDateTime::now_utc() + Duration::seconds(secs);
                Some(
                    dt.format(&Rfc3339)
                        .map_err(|err| AuthError::Validation(format!("invalid expiry: {err}")))?,
                )
            }
            None => None,
        };

        let generated = generate_api_key()?;
        let key_id = ApiKeyId::generate().as_str().to_owned();

        let record = db
            .create_api_key(&NewApiKey {
                id: key_id.clone(),
                workspace_id: workspace_id.to_owned(),
                project_id: project.id.clone(),
                created_by_user_id: created_by_user_id.map(str::to_owned),
                name: trimmed_name.to_owned(),
                lookup_id: generated.lookup_id.clone(),
                secret_hash: generated.secret_hash,
                scopes_json,
                expires_at,
            })
            .await?;

        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(workspace_id.to_owned()),
            project_id: Some(project.id),
            actor_type: if created_by_user_id.is_some() {
                ActorType::User.as_str().to_owned()
            } else {
                ActorType::System.as_str().to_owned()
            },
            actor_id: created_by_user_id.map(str::to_owned),
            action: "api_key.created".to_owned(),
            resource_type: "api_key".to_owned(),
            resource_id: Some(key_id),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id,
            ip_addr,
            detail_json: format!("{{\"lookup_id\":\"{}\"}}", generated.lookup_id),
        })
        .await?;

        Ok(CreatedApiKey {
            record,
            plaintext_key: generated.plaintext_key,
        })
    }

    /// Authenticates an `Authorization: Bearer sk-open-<lookup_id>_<secret>` API key using indexed
    /// `lookup_id` lookup and constant-time SHA-256 verification (PRD Section 7.2).
    pub async fn authenticate_api_key(
        db: &Database,
        raw_key: &str,
    ) -> Result<ApiKeyPrincipal, AuthError> {
        let parsed = parse_api_key(raw_key).map_err(|_| AuthError::InvalidApiKey)?;
        let record = db
            .find_api_key_by_lookup_id(&parsed.lookup_id)
            .await?
            .ok_or(AuthError::InvalidApiKey)?;

        if record.revoked_at.is_some() {
            return Err(AuthError::InvalidApiKey);
        }

        if let Some(ref exp) = record.expires_at
            && is_expired(exp)?
        {
            return Err(AuthError::InvalidApiKey);
        }

        if !verify_token_sha256(parsed.secret.expose_secret(), &record.secret_hash) {
            return Err(AuthError::InvalidApiKey);
        }

        let scopes: Vec<String> = serde_json::from_str(&record.scopes_json).unwrap_or_default();

        let _ = db.touch_api_key_last_used(&record.id).await;

        Ok(ApiKeyPrincipal {
            key_id: record.id,
            lookup_id: record.lookup_id,
            name: record.name,
            workspace_id: record.workspace_id,
            project_id: record.project_id,
            scopes,
        })
    }

    /// Enforces workspace + project + scope isolation for an API key principal.
    pub fn authorize_api_key(
        principal: &ApiKeyPrincipal,
        target_workspace_id: &str,
        target_project_id: &str,
        required_scope: &str,
    ) -> Result<(), AuthError> {
        if principal.workspace_id != target_workspace_id {
            return Err(AuthError::Forbidden(
                "API key is not authorized for target workspace".to_owned(),
            ));
        }
        if principal.project_id != target_project_id {
            return Err(AuthError::Forbidden(
                "API key is not authorized for target project".to_owned(),
            ));
        }
        if !principal.has_scope(required_scope) {
            return Err(AuthError::Forbidden(format!(
                "API key lacks required scope '{required_scope}'"
            )));
        }
        Ok(())
    }

    /// Revokes an API key strictly within `(workspace_id, project_id)` and logs an audit entry.
    pub async fn revoke_api_key(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        id_or_lookup_id: &str,
        actor_user_id: Option<&str>,
        request_id: Option<String>,
        ip_addr: Option<String>,
    ) -> Result<(), AuthError> {
        let revoked = db
            .revoke_api_key_in_project(workspace_id, project_id, id_or_lookup_id)
            .await?;
        if !revoked {
            return Err(AuthError::NotFound(format!(
                "active API key '{id_or_lookup_id}' in project '{project_id}'"
            )));
        }

        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(workspace_id.to_owned()),
            project_id: Some(project_id.to_owned()),
            actor_type: if actor_user_id.is_some() {
                ActorType::User.as_str().to_owned()
            } else {
                ActorType::System.as_str().to_owned()
            },
            actor_id: actor_user_id.map(str::to_owned),
            action: "api_key.revoked".to_owned(),
            resource_type: "api_key".to_owned(),
            resource_id: Some(id_or_lookup_id.to_owned()),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id,
            ip_addr,
            detail_json: "{}".to_owned(),
        })
        .await?;

        Ok(())
    }
}

#[must_use]
pub fn role_grants_permission(
    user_role: UserRole,
    workspace_role: WorkspaceRole,
    permission: Permission,
) -> bool {
    match permission {
        Permission::ManageSystem | Permission::ManageUsers => user_role == UserRole::Admin,
        Permission::ReadAuditLogs => {
            user_role == UserRole::Admin
                || matches!(workspace_role, WorkspaceRole::Owner | WorkspaceRole::Admin)
        }
        Permission::ManageWorkspace
        | Permission::ManageProjects
        | Permission::ReadApiKeys
        | Permission::ManageApiKeys
        | Permission::ManageProviders => {
            matches!(workspace_role, WorkspaceRole::Owner | WorkspaceRole::Admin)
        }
        Permission::ReadProjects
        | Permission::ReadProviders
        | Permission::ReadModels
        | Permission::UseGateway => true,
    }
}

fn validate_scopes(scopes: &[String]) -> Result<Vec<String>, AuthError> {
    let mut cleaned = Vec::with_capacity(scopes.len());
    for s in scopes {
        let trimmed = s.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-' | b'*'))
        {
            return Err(AuthError::Validation(format!("invalid scope '{trimmed}'")));
        }
        cleaned.push(trimmed.to_owned());
    }
    Ok(cleaned)
}

fn is_expired(rfc3339: &str) -> Result<bool, AuthError> {
    let parsed =
        OffsetDateTime::parse(rfc3339, &Rfc3339).map_err(|_| AuthError::Unauthenticated)?;
    Ok(parsed <= OffsetDateTime::now_utc())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use open_config::StorageConfig;
    use open_identity::{IdentityService, SetupRequest};
    use open_security::{KeyRing, MasterKey, MasterKeySource, hash_password};
    use tempfile::TempDir;

    use super::*;

    async fn setup_test_env() -> Option<(TempDir, Database, open_identity::SetupResult)> {
        let tmp = TempDir::new().ok()?;
        let cfg = StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            database_path: None,
            max_connections: 4,
            busy_timeout_ms: 5_000,
        };
        let db = Database::connect_and_migrate(&cfg).await.ok()?;
        let key = MasterKey::generate("v1").ok()?;
        let ring = KeyRing::from_single(key, MasterKeySource::InMemory);
        let setup = IdentityService::bootstrap_setup(
            &db,
            &ring,
            SetupRequest {
                username: "admin".to_owned(),
                email: Some("admin@local.test".to_owned()),
                workspace_name: "Default Workspace".to_owned(),
                project_name: "Default Project".to_owned(),
            },
            "super-secure-admin-password-123",
        )
        .await
        .ok()?;
        Some((tmp, db, setup))
    }

    #[tokio::test]
    async fn session_login_csrf_and_revocation_lifecycle() {
        let env = setup_test_env().await;
        assert!(env.is_some());
        let Some((_tmp, db, setup)) = env else {
            return;
        };

        // Wrong password fails.
        let bad = AuthService::login_with_password(
            &db,
            "admin",
            "wrong-password-12345",
            24,
            None,
            None,
            None,
        )
        .await;
        assert!(matches!(bad, Err(AuthError::InvalidCredentials)));

        // Correct password succeeds.
        let login = AuthService::login_with_password(
            &db,
            "admin",
            "super-secure-admin-password-123",
            24,
            Some("test-agent".to_owned()),
            Some("127.0.0.1".to_owned()),
            Some("req-login-1".to_owned()),
        )
        .await;
        assert!(login.is_ok());
        let Ok(login) = login else {
            return;
        };

        // Session authenticates and CSRF verifies.
        let principal =
            AuthService::authenticate_session(&db, login.session_token.expose_secret()).await;
        assert!(principal.is_ok());
        let Ok(principal) = principal else {
            return;
        };
        assert_eq!(principal.default_workspace_id, setup.workspace.id);
        assert!(
            AuthService::verify_csrf(&principal, Some(login.csrf_token.expose_secret())).is_ok()
        );
        assert!(matches!(
            AuthService::verify_csrf(&principal, Some("forged-csrf")),
            Err(AuthError::InvalidCsrf)
        ));

        // Logout revokes session.
        let logout = AuthService::logout_session(&db, &principal, None, None).await;
        assert!(logout.is_ok());
        let after =
            AuthService::authenticate_session(&db, login.session_token.expose_secret()).await;
        assert!(matches!(after, Err(AuthError::SessionRevoked)));

        let _ = Path::new("");
        db.close().await;
    }

    #[tokio::test]
    async fn enforces_cross_workspace_and_cross_project_isolation() {
        let env = setup_test_env().await;
        assert!(env.is_some());
        let Some((_tmp, db, setup)) = env else {
            return;
        };

        // Create second isolated workspace & user.
        let ws2 = db
            .create_workspace("ws_second_tenant", "tenant-two", "Tenant Two", false)
            .await;
        assert!(ws2.is_ok());
        let Ok(ws2) = ws2 else {
            return;
        };

        let member_hash = hash_password("member-strong-password-456");
        assert!(member_hash.is_ok());
        let Ok(member_hash) = member_hash else {
            return;
        };
        let member = db
            .create_user_in_workspace(&open_storage::NewWorkspaceUser {
                user_id: "usr_tenant_two",
                username: "alice",
                email: None,
                password_hash: &member_hash,
                role: "member",
                workspace_id: &ws2.id,
                workspace_role: "member",
            })
            .await;
        assert!(member.is_ok());

        let alice_login = AuthService::login_with_password(
            &db,
            "alice",
            "member-strong-password-456",
            24,
            None,
            None,
            None,
        )
        .await;
        assert!(alice_login.is_ok());
        let Ok(alice_login) = alice_login else {
            return;
        };
        let alice_principal =
            AuthService::authenticate_session(&db, alice_login.session_token.expose_secret()).await;
        assert!(alice_principal.is_ok());
        let Ok(alice_principal) = alice_principal else {
            return;
        };

        // Alice CANNOT access workspace 1.
        let cross_ws = AuthService::authorize_workspace_action(
            &db,
            &alice_principal,
            &setup.workspace.id,
            Permission::ReadProjects,
        )
        .await;
        assert!(matches!(cross_ws, Err(AuthError::Forbidden(_))));

        // Alice CAN read projects in her own workspace 2, but CANNOT manage API keys as Member.
        assert!(
            AuthService::authorize_workspace_action(
                &db,
                &alice_principal,
                &ws2.id,
                Permission::ReadProjects,
            )
            .await
            .is_ok()
        );
        assert!(matches!(
            AuthService::authorize_workspace_action(
                &db,
                &alice_principal,
                &ws2.id,
                Permission::ManageApiKeys,
            )
            .await,
            Err(AuthError::Forbidden(_))
        ));

        // API key created for project A cannot authorize project B or workspace 2.
        let proj_b =
            IdentityService::create_project(&db, &setup.workspace.id, "proj-b", "Project B").await;
        assert!(proj_b.is_ok());
        let Ok(proj_b) = proj_b else {
            return;
        };

        let created = AuthService::create_api_key(
            &db,
            &setup.workspace.id,
            &setup.project.id,
            Some(setup.admin_user_id.as_str()),
            "app-key",
            &["gateway:chat".to_owned()],
            Some(30),
            None,
            None,
        )
        .await;
        assert!(created.is_ok());
        let Ok(created) = created else {
            return;
        };

        let key_principal =
            AuthService::authenticate_api_key(&db, created.plaintext_key.expose_secret()).await;
        assert!(key_principal.is_ok());
        let Ok(key_principal) = key_principal else {
            return;
        };

        assert!(
            AuthService::authorize_api_key(
                &key_principal,
                &setup.workspace.id,
                &setup.project.id,
                "gateway:chat",
            )
            .is_ok()
        );
        assert!(matches!(
            AuthService::authorize_api_key(
                &key_principal,
                &setup.workspace.id,
                &proj_b.id,
                "gateway:chat",
            ),
            Err(AuthError::Forbidden(_))
        ));
        assert!(matches!(
            AuthService::authorize_api_key(
                &key_principal,
                &ws2.id,
                &setup.project.id,
                "gateway:chat",
            ),
            Err(AuthError::Forbidden(_))
        ));
        assert!(matches!(
            AuthService::authorize_api_key(
                &key_principal,
                &setup.workspace.id,
                &setup.project.id,
                "admin:write",
            ),
            Err(AuthError::Forbidden(_))
        ));

        // Revoked key must fail authentication immediately.
        let rev = AuthService::revoke_api_key(
            &db,
            &setup.workspace.id,
            &setup.project.id,
            &created.record.id,
            Some(setup.admin_user_id.as_str()),
            None,
            None,
        )
        .await;
        assert!(rev.is_ok());
        assert!(matches!(
            AuthService::authenticate_api_key(&db, created.plaintext_key.expose_secret()).await,
            Err(AuthError::InvalidApiKey)
        ));

        db.close().await;
    }
}
