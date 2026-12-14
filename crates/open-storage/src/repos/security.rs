use serde::{Deserialize, Serialize};

use crate::db::now_rfc3339;
use crate::{Database, StorageError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedSecretRecord {
    pub id: String,
    pub workspace_id: Option<String>,
    pub purpose: String,
    pub aad_context: String,
    pub key_id: String,
    pub ciphertext: Vec<u8>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: String,
    pub workspace_id: Option<String>,
    pub project_id: Option<String>,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub outcome: String,
    pub request_id: Option<String>,
    pub ip_addr: Option<String>,
    pub detail_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewAuditLog {
    pub id: String,
    pub workspace_id: Option<String>,
    pub project_id: Option<String>,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub outcome: String,
    pub request_id: Option<String>,
    pub ip_addr: Option<String>,
    pub detail_json: String,
}

impl Database {
    /// Lists all encrypted secrets (used during master key rotation and startup canary verification).
    pub async fn list_encrypted_secrets(&self) -> Result<Vec<EncryptedSecretRecord>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT id, workspace_id, purpose, aad_context, key_id, ciphertext, created_at, updated_at
            FROM encrypted_secrets
            ORDER BY created_at ASC
            "#
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| EncryptedSecretRecord {
                id: r.id,
                workspace_id: r.workspace_id,
                purpose: r.purpose,
                aad_context: r.aad_context,
                key_id: r.key_id,
                ciphertext: r.ciphertext,
                created_at: r.created_at,
                updated_at: r.updated_at,
            })
            .collect())
    }

    /// Atomically updates re-encrypted secret ciphertexts and `key_id` values inside a single transaction.
    pub async fn apply_rotated_secrets(
        &self,
        updates: &[(String, String, Vec<u8>)],
    ) -> Result<usize, StorageError> {
        let now = now_rfc3339()?;
        let mut tx = self.pool().begin().await?;
        let mut rotated = 0usize;

        for (id, new_key_id, new_ciphertext) in updates {
            let res = sqlx::query!(
                r#"
                UPDATE encrypted_secrets
                SET key_id = ?2, ciphertext = ?3, updated_at = ?4
                WHERE id = ?1
                "#,
                id,
                new_key_id,
                new_ciphertext,
                now
            )
            .execute(&mut *tx)
            .await?;
            if res.rows_affected() > 0 {
                rotated += 1;
            }
        }

        tx.commit().await?;
        Ok(rotated)
    }

    /// Appends an immutable security/admin audit log entry.
    pub async fn append_audit_log(&self, entry: &NewAuditLog) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO audit_logs (
                id, workspace_id, project_id, actor_type, actor_id,
                action, resource_type, resource_id, outcome, request_id,
                ip_addr, detail_json, created_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            "#,
            entry.id,
            entry.workspace_id,
            entry.project_id,
            entry.actor_type,
            entry.actor_id,
            entry.action,
            entry.resource_type,
            entry.resource_id,
            entry.outcome,
            entry.request_id,
            entry.ip_addr,
            entry.detail_json,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Lists paginated audit logs scoped to a workspace (plus global system events where `workspace_id IS NULL` if requested).
    pub async fn list_audit_logs_in_workspace(
        &self,
        workspace_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<AuditLogRecord>, StorageError> {
        let clamped_limit = limit.clamp(1, 200);
        let clamped_offset = offset.max(0);
        let rows = sqlx::query!(
            r#"
            SELECT id, workspace_id, project_id, actor_type, actor_id,
                   action, resource_type, resource_id, outcome, request_id,
                   ip_addr, detail_json, created_at
            FROM audit_logs
            WHERE workspace_id = ?1
            ORDER BY created_at DESC
            LIMIT ?2 OFFSET ?3
            "#,
            workspace_id,
            clamped_limit,
            clamped_offset
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| AuditLogRecord {
                id: r.id,
                workspace_id: r.workspace_id,
                project_id: r.project_id,
                actor_type: r.actor_type,
                actor_id: r.actor_id,
                action: r.action,
                resource_type: r.resource_type,
                resource_id: r.resource_id,
                outcome: r.outcome,
                request_id: r.request_id,
                ip_addr: r.ip_addr,
                detail_json: r.detail_json,
                created_at: r.created_at,
            })
            .collect())
    }
}
