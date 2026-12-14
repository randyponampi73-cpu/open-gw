//! Identity, workspace, project, initial setup bootstrap, and master-key rotation services for OPEN.

use open_core::{ActorType, AuditLogId, AuditOutcome, ProjectId, UserId, WorkspaceId};
use open_security::{EncryptedSecret, KeyRing, MasterKey, SecurityError, hash_password};
use open_storage::{
    BootstrapParams, Database, NewAuditLog, NewProject, ProjectRecord, StorageError,
    WorkspaceRecord,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;

pub const SYSTEM_CANARY_AAD: &str = "open:system_canary:v1";
const SYSTEM_CANARY_PLAINTEXT: &[u8] = b"OPEN-MASTER-KEY-VERIFICATION-CANARY";

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("OPEN is already initialized (an active administrator account exists)")]
    AlreadyInitialized,

    #[error("validation error: {0}")]
    Validation(String),

    #[error("resource not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("security error: {0}")]
    Security(#[from] SecurityError),

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupRequest {
    pub username: String,
    pub email: Option<String>,
    pub workspace_name: String,
    pub project_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetupResult {
    pub admin_user_id: UserId,
    pub admin_username: String,
    pub workspace: WorkspaceRecord,
    pub project: ProjectRecord,
    pub active_key_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationResult {
    pub previous_key_id: String,
    pub new_key_id: String,
    pub rotated_records: usize,
}

/// Domain service managing setup bootstrap, workspaces, projects, and master-key rotation.
pub struct IdentityService;

impl IdentityService {
    /// Atomically creates the initial administrator (no default password), default workspace,
    /// default project, encrypted master-key verification canary, and audit record.
    pub async fn bootstrap_setup(
        db: &Database,
        keyring: &KeyRing,
        req: SetupRequest,
        password: &str,
    ) -> Result<SetupResult, IdentityError> {
        if db.count_admins().await? > 0 {
            return Err(IdentityError::AlreadyInitialized);
        }

        let username = validate_username(&req.username)?;
        let workspace_name = validate_display_name(&req.workspace_name, "workspace_name")?;
        let project_name = validate_display_name(&req.project_name, "project_name")?;
        let password_hash = hash_password(password)?;

        let admin_user_id = UserId::generate();
        let workspace_id = WorkspaceId::generate();
        let project_id = ProjectId::generate();
        let canary_id = format!("sec_{}", AuditLogId::generate().as_str());

        let canary = keyring.encrypt(SYSTEM_CANARY_AAD.as_bytes(), SYSTEM_CANARY_PLAINTEXT)?;

        let params = BootstrapParams {
            admin_user_id: admin_user_id.as_str().to_owned(),
            admin_username: username.clone(),
            admin_email: req
                .email
                .map(|e| e.trim().to_owned())
                .filter(|e| !e.is_empty()),
            admin_password_hash: password_hash,
            workspace_id: workspace_id.as_str().to_owned(),
            workspace_slug: "default".to_owned(),
            workspace_name: workspace_name.clone(),
            project_id: project_id.as_str().to_owned(),
            project_slug: "default".to_owned(),
            project_name: project_name.clone(),
            canary_secret_id: canary_id,
            canary_key_id: canary.key_id.clone(),
            canary_aad_context: SYSTEM_CANARY_AAD.to_owned(),
            canary_ciphertext: canary.ciphertext,
        };

        db.bootstrap_initial_setup(&params).await?;

        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: Some(workspace_id.as_str().to_owned()),
            project_id: Some(project_id.as_str().to_owned()),
            actor_type: ActorType::System.as_str().to_owned(),
            actor_id: Some(admin_user_id.as_str().to_owned()),
            action: "system.setup".to_owned(),
            resource_type: "workspace".to_owned(),
            resource_id: Some(workspace_id.as_str().to_owned()),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id: None,
            ip_addr: None,
            detail_json: format!(
                "{{\"username\":\"{username}\",\"key_id\":\"{}\"}}",
                keyring.active_key_id()
            ),
        })
        .await?;

        let workspace = db
            .find_default_workspace()
            .await?
            .ok_or_else(|| IdentityError::NotFound("default workspace".to_owned()))?;
        let project = db
            .find_project_in_workspace(&workspace.id, "default")
            .await?
            .ok_or_else(|| IdentityError::NotFound("default project".to_owned()))?;

        info!(
            admin_user_id = %admin_user_id,
            workspace_id = %workspace.id,
            project_id = %project.id,
            key_id = %keyring.active_key_id(),
            "OPEN initial setup completed"
        );

        Ok(SetupResult {
            admin_user_id,
            admin_username: username,
            workspace,
            project,
            active_key_id: keyring.active_key_id().to_owned(),
        })
    }

    /// Verifies that the configured [`KeyRing`] can decrypt stored `system_canary` rows.
    /// Fails loudly if a wrong master key is supplied at startup.
    pub async fn verify_master_key_canary(
        db: &Database,
        keyring: &KeyRing,
    ) -> Result<(), IdentityError> {
        let secrets = db.list_encrypted_secrets().await?;
        for record in secrets.into_iter().filter(|r| r.purpose == "system_canary") {
            let enc = EncryptedSecret {
                key_id: record.key_id,
                ciphertext: record.ciphertext,
            };
            let plaintext = keyring.decrypt(record.aad_context.as_bytes(), &enc)?;
            if plaintext.as_slice() != SYSTEM_CANARY_PLAINTEXT {
                return Err(IdentityError::Security(SecurityError::DecryptionFailed));
            }
        }
        Ok(())
    }

    /// Re-encrypts all persisted rows in `encrypted_secrets` under `new_key` inside a single SQLite transaction.
    pub async fn rotate_master_key(
        db: &Database,
        current_ring: &KeyRing,
        new_key: MasterKey,
    ) -> Result<(KeyRing, RotationResult), IdentityError> {
        let previous_key_id = current_ring.active_key_id().to_owned();
        let next_ring = current_ring.with_rotated_active(new_key)?;
        let secrets = db.list_encrypted_secrets().await?;

        let mut updates = Vec::with_capacity(secrets.len());
        for rec in secrets {
            let old_enc = EncryptedSecret {
                key_id: rec.key_id,
                ciphertext: rec.ciphertext,
            };
            let new_enc = next_ring.reencrypt(rec.aad_context.as_bytes(), &old_enc)?;
            updates.push((rec.id, new_enc.key_id, new_enc.ciphertext));
        }

        let rotated_secrets = db.apply_rotated_secrets(&updates).await?;

        // Also re-encrypt any active provider_connections credentials under the rotated key_id.
        let connections = db.list_all_encrypted_provider_connections().await?;
        let mut conn_updates = Vec::with_capacity(connections.len());
        for conn in connections {
            let aad = format!("provider_conn:{}:{}", conn.workspace_id, conn.provider_id);
            let old_secret = EncryptedSecret {
                key_id: conn.key_id.clone(),
                ciphertext: conn.encrypted_secret,
            };
            let new_secret = next_ring.reencrypt(aad.as_bytes(), &old_secret)?;

            let new_refresh = match conn.encrypted_refresh_token {
                Some(rt) if !rt.is_empty() => {
                    let old_rt = EncryptedSecret {
                        key_id: conn.key_id.clone(),
                        ciphertext: rt,
                    };
                    Some(next_ring.reencrypt(aad.as_bytes(), &old_rt)?.ciphertext)
                }
                _ => None,
            };

            conn_updates.push(open_storage::RotatedConnectionSecret {
                id: conn.id,
                new_key_id: new_secret.key_id,
                new_encrypted_secret: new_secret.ciphertext,
                new_encrypted_refresh_token: new_refresh,
            });
        }
        let rotated_conns = db.apply_rotated_connection_secrets(&conn_updates).await?;
        let rotated_records = rotated_secrets + rotated_conns;
        let new_key_id = next_ring.active_key_id().to_owned();

        let default_ws = db.find_default_workspace().await?.map(|w| w.id);
        db.append_audit_log(&NewAuditLog {
            id: AuditLogId::generate().as_str().to_owned(),
            workspace_id: default_ws,
            project_id: None,
            actor_type: ActorType::System.as_str().to_owned(),
            actor_id: None,
            action: "security.master_key_rotated".to_owned(),
            resource_type: "master_key".to_owned(),
            resource_id: Some(new_key_id.clone()),
            outcome: AuditOutcome::Success.as_str().to_owned(),
            request_id: None,
            ip_addr: None,
            detail_json: format!(
                "{{\"previous_key_id\":\"{previous_key_id}\",\"new_key_id\":\"{new_key_id}\",\"rotated_records\":{rotated_records}}}"
            ),
        })
        .await?;

        Ok((
            next_ring,
            RotationResult {
                previous_key_id,
                new_key_id,
                rotated_records,
            },
        ))
    }

    /// Creates a new project strictly inside `workspace_id`.
    pub async fn create_project(
        db: &Database,
        workspace_id: &str,
        slug: &str,
        name: &str,
    ) -> Result<ProjectRecord, IdentityError> {
        let slug = validate_slug(slug)?;
        let name = validate_display_name(name, "name")?;

        if db
            .find_project_in_workspace(workspace_id, &slug)
            .await?
            .is_some()
        {
            return Err(IdentityError::Conflict(format!(
                "project slug '{slug}' already exists in workspace"
            )));
        }

        let project = db
            .create_project(&NewProject {
                id: ProjectId::generate().as_str().to_owned(),
                workspace_id: workspace_id.to_owned(),
                slug,
                name,
                is_default: false,
            })
            .await?;

        Ok(project)
    }

    pub async fn list_projects(
        db: &Database,
        workspace_id: &str,
    ) -> Result<Vec<ProjectRecord>, IdentityError> {
        Ok(db.list_projects_in_workspace(workspace_id).await?)
    }

    pub async fn get_project(
        db: &Database,
        workspace_id: &str,
        id_or_slug: &str,
    ) -> Result<ProjectRecord, IdentityError> {
        db.find_project_in_workspace(workspace_id, id_or_slug)
            .await?
            .ok_or_else(|| IdentityError::NotFound(format!("project '{id_or_slug}'")))
    }
}

pub fn validate_username(raw: &str) -> Result<String, IdentityError> {
    let trimmed = raw.trim();
    if trimmed.len() < 3 || trimmed.len() > 64 {
        return Err(IdentityError::Validation(
            "username must be between 3 and 64 characters".to_owned(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(IdentityError::Validation(
            "username may only contain ASCII letters, digits, '-', '_', and '.'".to_owned(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub fn validate_slug(raw: &str) -> Result<String, IdentityError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.len() < 2 || trimmed.len() > 64 {
        return Err(IdentityError::Validation(
            "slug must be between 2 and 64 characters".to_owned(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
    {
        return Err(IdentityError::Validation(
            "slug must use lowercase ASCII letters, digits, or internal hyphens".to_owned(),
        ));
    }
    Ok(trimmed)
}

fn validate_display_name(raw: &str, field: &str) -> Result<String, IdentityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 120 {
        return Err(IdentityError::Validation(format!(
            "{field} must be between 1 and 120 characters"
        )));
    }
    Ok(trimmed.to_owned())
}
