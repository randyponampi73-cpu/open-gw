use serde::{Deserialize, Serialize};

use crate::db::now_rfc3339;
use crate::{Database, StorageError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub user_id: String,
    #[serde(skip_serializing)]
    pub token_hash: String,
    #[serde(skip_serializing)]
    pub csrf_token_hash: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub user_agent: Option<String>,
    pub ip_addr: Option<String>,
    pub created_at: String,
    pub last_seen_at: String,
}

#[derive(Debug, Clone)]
pub struct NewSession {
    pub id: String,
    pub user_id: String,
    pub token_hash: String,
    pub csrf_token_hash: String,
    pub expires_at: String,
    pub user_agent: Option<String>,
    pub ip_addr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub created_by_user_id: Option<String>,
    pub name: String,
    pub lookup_id: String,
    #[serde(skip_serializing)]
    pub secret_hash: String,
    pub scopes_json: String,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewApiKey {
    pub id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub created_by_user_id: Option<String>,
    pub name: String,
    pub lookup_id: String,
    pub secret_hash: String,
    pub scopes_json: String,
    pub expires_at: Option<String>,
}

impl Database {
    pub async fn create_session(&self, input: &NewSession) -> Result<SessionRecord, StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO sessions (id, user_id, token_hash, csrf_token_hash, expires_at, revoked_at, user_agent, ip_addr, created_at, last_seen_at)
            VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?8)
            "#,
            input.id,
            input.user_id,
            input.token_hash,
            input.csrf_token_hash,
            input.expires_at,
            input.user_agent,
            input.ip_addr,
            now
        )
        .execute(self.pool())
        .await?;

        Ok(SessionRecord {
            id: input.id.clone(),
            user_id: input.user_id.clone(),
            token_hash: input.token_hash.clone(),
            csrf_token_hash: input.csrf_token_hash.clone(),
            expires_at: input.expires_at.clone(),
            revoked_at: None,
            user_agent: input.user_agent.clone(),
            ip_addr: input.ip_addr.clone(),
            created_at: now.clone(),
            last_seen_at: now,
        })
    }

    pub async fn find_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<SessionRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, user_id, token_hash, csrf_token_hash, expires_at, revoked_at, user_agent, ip_addr, created_at, last_seen_at
            FROM sessions
            WHERE token_hash = ?1
            LIMIT 1
            "#,
            token_hash
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| SessionRecord {
            id: r.id,
            user_id: r.user_id,
            token_hash: r.token_hash,
            csrf_token_hash: r.csrf_token_hash,
            expires_at: r.expires_at,
            revoked_at: r.revoked_at,
            user_agent: r.user_agent,
            ip_addr: r.ip_addr,
            created_at: r.created_at,
            last_seen_at: r.last_seen_at,
        }))
    }

    pub async fn revoke_session(&self, session_id: &str) -> Result<bool, StorageError> {
        let now = now_rfc3339()?;
        let res = sqlx::query!(
            r#"
            UPDATE sessions
            SET revoked_at = ?2
            WHERE id = ?1 AND revoked_at IS NULL
            "#,
            session_id,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn touch_session_last_seen(&self, session_id: &str) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            "UPDATE sessions SET last_seen_at = ?2 WHERE id = ?1",
            session_id,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn create_api_key(&self, input: &NewApiKey) -> Result<ApiKeyRecord, StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO api_keys (id, workspace_id, project_id, created_by_user_id, name, lookup_id, secret_hash, scopes_json, expires_at, revoked_at, last_used_at, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, ?10)
            "#,
            input.id,
            input.workspace_id,
            input.project_id,
            input.created_by_user_id,
            input.name,
            input.lookup_id,
            input.secret_hash,
            input.scopes_json,
            input.expires_at,
            now
        )
        .execute(self.pool())
        .await?;

        Ok(ApiKeyRecord {
            id: input.id.clone(),
            workspace_id: input.workspace_id.clone(),
            project_id: input.project_id.clone(),
            created_by_user_id: input.created_by_user_id.clone(),
            name: input.name.clone(),
            lookup_id: input.lookup_id.clone(),
            secret_hash: input.secret_hash.clone(),
            scopes_json: input.scopes_json.clone(),
            expires_at: input.expires_at.clone(),
            revoked_at: None,
            last_used_at: None,
            created_at: now,
        })
    }

    /// Indexed O(1) lookup of an OPEN API key by `lookup_id`.
    pub async fn find_api_key_by_lookup_id(
        &self,
        lookup_id: &str,
    ) -> Result<Option<ApiKeyRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, workspace_id, project_id, created_by_user_id, name, lookup_id, secret_hash, scopes_json, expires_at, revoked_at, last_used_at, created_at
            FROM api_keys
            WHERE lookup_id = ?1
            LIMIT 1
            "#,
            lookup_id
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| ApiKeyRecord {
            id: r.id,
            workspace_id: r.workspace_id,
            project_id: r.project_id,
            created_by_user_id: r.created_by_user_id,
            name: r.name,
            lookup_id: r.lookup_id,
            secret_hash: r.secret_hash,
            scopes_json: r.scopes_json,
            expires_at: r.expires_at,
            revoked_at: r.revoked_at,
            last_used_at: r.last_used_at,
            created_at: r.created_at,
        }))
    }

    /// Lists API keys strictly scoped to `(workspace_id, project_id)`.
    pub async fn list_api_keys_in_project(
        &self,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<Vec<ApiKeyRecord>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT id, workspace_id, project_id, created_by_user_id, name, lookup_id, secret_hash, scopes_json, expires_at, revoked_at, last_used_at, created_at
            FROM api_keys
            WHERE workspace_id = ?1 AND project_id = ?2
            ORDER BY created_at DESC
            "#,
            workspace_id,
            project_id
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ApiKeyRecord {
                id: r.id,
                workspace_id: r.workspace_id,
                project_id: r.project_id,
                created_by_user_id: r.created_by_user_id,
                name: r.name,
                lookup_id: r.lookup_id,
                secret_hash: r.secret_hash,
                scopes_json: r.scopes_json,
                expires_at: r.expires_at,
                revoked_at: r.revoked_at,
                last_used_at: r.last_used_at,
                created_at: r.created_at,
            })
            .collect())
    }

    /// Revokes an API key strictly scoped to `(workspace_id, project_id)` by `id` or `lookup_id`.
    pub async fn revoke_api_key_in_project(
        &self,
        workspace_id: &str,
        project_id: &str,
        id_or_lookup_id: &str,
    ) -> Result<bool, StorageError> {
        let now = now_rfc3339()?;
        let res = sqlx::query!(
            r#"
            UPDATE api_keys
            SET revoked_at = ?4
            WHERE workspace_id = ?1
              AND project_id = ?2
              AND (id = ?3 OR lookup_id = ?3)
              AND revoked_at IS NULL
            "#,
            workspace_id,
            project_id,
            id_or_lookup_id,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Revokes an API key within a workspace by `id` or `lookup_id` (used by CLI `open-gw keys revoke`).
    pub async fn revoke_api_key_in_workspace(
        &self,
        workspace_id: &str,
        id_or_lookup_id: &str,
    ) -> Result<bool, StorageError> {
        let now = now_rfc3339()?;
        let res = sqlx::query!(
            r#"
            UPDATE api_keys
            SET revoked_at = ?3
            WHERE workspace_id = ?1
              AND (id = ?2 OR lookup_id = ?2)
              AND revoked_at IS NULL
            "#,
            workspace_id,
            id_or_lookup_id,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn touch_api_key_last_used(&self, key_id: &str) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            "UPDATE api_keys SET last_used_at = ?2 WHERE id = ?1",
            key_id,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }
}
