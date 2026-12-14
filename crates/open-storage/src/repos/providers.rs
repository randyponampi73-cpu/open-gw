use serde::{Deserialize, Serialize};

use crate::db::now_rfc3339;
use crate::{Database, StorageError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCatalogRecord {
    pub id: String,
    pub name: String,
    pub description: String,
    pub auth_methods_json: String,
    pub integration_status: String,
    pub runtime_status: String,
    pub docs_url: Option<String>,
    pub verified_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct UpsertProviderCatalog {
    pub id: String,
    pub name: String,
    pub description: String,
    pub auth_methods_json: String,
    pub integration_status: String,
    pub runtime_status: String,
    pub docs_url: Option<String>,
    pub verified_at: Option<String>,
}

/// Encrypted provider connection persisted in SQLite.
/// `encrypted_secret` and `encrypted_refresh_token` are NEVER serialized to API responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderConnectionRecord {
    pub id: String,
    pub workspace_id: String,
    pub provider_id: String,
    pub display_name: String,
    pub auth_method: String,
    pub status: String,
    pub key_id: String,
    #[serde(skip_serializing)]
    pub encrypted_secret: Vec<u8>,
    #[serde(skip_serializing)]
    pub encrypted_refresh_token: Option<Vec<u8>>,
    pub scopes_json: String,
    pub token_expires_at: Option<String>,
    pub last_verified_at: Option<String>,
    pub last_error_code: Option<String>,
    pub created_by_user_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct UpsertProviderConnection {
    pub id: String,
    pub workspace_id: String,
    pub provider_id: String,
    pub display_name: String,
    pub auth_method: String,
    pub status: String,
    pub key_id: String,
    pub encrypted_secret: Vec<u8>,
    pub encrypted_refresh_token: Option<Vec<u8>>,
    pub scopes_json: String,
    pub token_expires_at: Option<String>,
    pub last_verified_at: Option<String>,
    pub last_error_code: Option<String>,
    pub created_by_user_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderModelRecord {
    pub id: String,
    pub workspace_id: String,
    pub provider_id: String,
    pub connection_id: String,
    pub model_id: String,
    pub display_name: String,
    pub context_window: Option<i64>,
    pub max_input_tokens: Option<i64>,
    pub max_output_tokens: Option<i64>,
    pub capabilities_json: String,
    pub is_enabled: bool,
    pub is_available: bool,
    pub last_verified_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct UpsertProviderModel {
    pub id: String,
    pub workspace_id: String,
    pub provider_id: String,
    pub connection_id: String,
    pub model_id: String,
    pub display_name: String,
    pub context_window: Option<i64>,
    pub max_input_tokens: Option<i64>,
    pub max_output_tokens: Option<i64>,
    pub capabilities_json: String,
    pub is_enabled: bool,
    pub is_available: bool,
    pub last_verified_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthStateRecord {
    pub id: String,
    pub workspace_id: String,
    pub user_id: String,
    pub provider_id: String,
    pub state_hash: String,
    pub redirect_uri: String,
    pub scopes_json: String,
    pub key_id: String,
    pub encrypted_pkce_verifier: Vec<u8>,
    pub expires_at: String,
    pub consumed_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewOAuthState {
    pub id: String,
    pub workspace_id: String,
    pub user_id: String,
    pub provider_id: String,
    pub state_hash: String,
    pub redirect_uri: String,
    pub scopes_json: String,
    pub key_id: String,
    pub encrypted_pkce_verifier: Vec<u8>,
    pub expires_at: String,
}

/// Update item for transactional master-key rotation of `provider_connections`.
#[derive(Debug, Clone)]
pub struct RotatedConnectionSecret {
    pub id: String,
    pub new_key_id: String,
    pub new_encrypted_secret: Vec<u8>,
    pub new_encrypted_refresh_token: Option<Vec<u8>>,
}

impl Database {
    /// Synchronizes a built-in provider manifest entry into the `providers` catalog table.
    pub async fn upsert_provider_catalog(
        &self,
        item: &UpsertProviderCatalog,
    ) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO providers (
                id, name, description, auth_methods_json,
                integration_status, runtime_status, docs_url, verified_at,
                created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                auth_methods_json = excluded.auth_methods_json,
                integration_status = excluded.integration_status,
                runtime_status = excluded.runtime_status,
                docs_url = excluded.docs_url,
                verified_at = excluded.verified_at,
                updated_at = excluded.updated_at
            "#,
            item.id,
            item.name,
            item.description,
            item.auth_methods_json,
            item.integration_status,
            item.runtime_status,
            item.docs_url,
            item.verified_at,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn list_provider_catalog(&self) -> Result<Vec<ProviderCatalogRecord>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT id, name, description, auth_methods_json, integration_status, runtime_status,
                   docs_url, verified_at, created_at, updated_at
            FROM providers
            ORDER BY id ASC
            "#
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ProviderCatalogRecord {
                id: r.id,
                name: r.name,
                description: r.description,
                auth_methods_json: r.auth_methods_json,
                integration_status: r.integration_status,
                runtime_status: r.runtime_status,
                docs_url: r.docs_url,
                verified_at: r.verified_at,
                created_at: r.created_at,
                updated_at: r.updated_at,
            })
            .collect())
    }

    /// Creates or replaces a workspace's encrypted connection for a specific provider.
    pub async fn upsert_provider_connection(
        &self,
        input: &UpsertProviderConnection,
    ) -> Result<ProviderConnectionRecord, StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO provider_connections (
                id, workspace_id, provider_id, display_name, auth_method, status,
                key_id, encrypted_secret, encrypted_refresh_token, scopes_json,
                token_expires_at, last_verified_at, last_error_code, created_by_user_id,
                created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)
            ON CONFLICT(workspace_id, provider_id) DO UPDATE SET
                display_name = excluded.display_name,
                auth_method = excluded.auth_method,
                status = excluded.status,
                key_id = excluded.key_id,
                encrypted_secret = excluded.encrypted_secret,
                encrypted_refresh_token = excluded.encrypted_refresh_token,
                scopes_json = excluded.scopes_json,
                token_expires_at = excluded.token_expires_at,
                last_verified_at = excluded.last_verified_at,
                last_error_code = excluded.last_error_code,
                updated_at = excluded.updated_at
            "#,
            input.id,
            input.workspace_id,
            input.provider_id,
            input.display_name,
            input.auth_method,
            input.status,
            input.key_id,
            input.encrypted_secret,
            input.encrypted_refresh_token,
            input.scopes_json,
            input.token_expires_at,
            input.last_verified_at,
            input.last_error_code,
            input.created_by_user_id,
            now
        )
        .execute(self.pool())
        .await?;

        self.find_provider_connection(&input.workspace_id, &input.provider_id)
            .await?
            .ok_or_else(|| {
                StorageError::Invariant(
                    "provider connection missing immediately after upsert".to_owned(),
                )
            })
    }

    pub async fn find_provider_connection(
        &self,
        workspace_id: &str,
        provider_id: &str,
    ) -> Result<Option<ProviderConnectionRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, workspace_id, provider_id, display_name, auth_method, status,
                   key_id, encrypted_secret, encrypted_refresh_token, scopes_json,
                   token_expires_at, last_verified_at, last_error_code, created_by_user_id,
                   created_at, updated_at
            FROM provider_connections
            WHERE workspace_id = ?1 AND provider_id = ?2
            LIMIT 1
            "#,
            workspace_id,
            provider_id
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| ProviderConnectionRecord {
            id: r.id,
            workspace_id: r.workspace_id,
            provider_id: r.provider_id,
            display_name: r.display_name,
            auth_method: r.auth_method,
            status: r.status,
            key_id: r.key_id,
            encrypted_secret: r.encrypted_secret,
            encrypted_refresh_token: r.encrypted_refresh_token,
            scopes_json: r.scopes_json,
            token_expires_at: r.token_expires_at,
            last_verified_at: r.last_verified_at,
            last_error_code: r.last_error_code,
            created_by_user_id: r.created_by_user_id,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }))
    }

    pub async fn list_provider_connections_in_workspace(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ProviderConnectionRecord>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT id, workspace_id, provider_id, display_name, auth_method, status,
                   key_id, encrypted_secret, encrypted_refresh_token, scopes_json,
                   token_expires_at, last_verified_at, last_error_code, created_by_user_id,
                   created_at, updated_at
            FROM provider_connections
            WHERE workspace_id = ?1
            ORDER BY provider_id ASC
            "#,
            workspace_id
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ProviderConnectionRecord {
                id: r.id,
                workspace_id: r.workspace_id,
                provider_id: r.provider_id,
                display_name: r.display_name,
                auth_method: r.auth_method,
                status: r.status,
                key_id: r.key_id,
                encrypted_secret: r.encrypted_secret,
                encrypted_refresh_token: r.encrypted_refresh_token,
                scopes_json: r.scopes_json,
                token_expires_at: r.token_expires_at,
                last_verified_at: r.last_verified_at,
                last_error_code: r.last_error_code,
                created_by_user_id: r.created_by_user_id,
                created_at: r.created_at,
                updated_at: r.updated_at,
            })
            .collect())
    }

    /// Lists all active encrypted provider connections across workspaces for master key rotation.
    pub async fn list_all_encrypted_provider_connections(
        &self,
    ) -> Result<Vec<ProviderConnectionRecord>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT id, workspace_id, provider_id, display_name, auth_method, status,
                   key_id, encrypted_secret, encrypted_refresh_token, scopes_json,
                   token_expires_at, last_verified_at, last_error_code, created_by_user_id,
                   created_at, updated_at
            FROM provider_connections
            WHERE length(encrypted_secret) > 0
            ORDER BY created_at ASC
            "#
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ProviderConnectionRecord {
                id: r.id,
                workspace_id: r.workspace_id,
                provider_id: r.provider_id,
                display_name: r.display_name,
                auth_method: r.auth_method,
                status: r.status,
                key_id: r.key_id,
                encrypted_secret: r.encrypted_secret,
                encrypted_refresh_token: r.encrypted_refresh_token,
                scopes_json: r.scopes_json,
                token_expires_at: r.token_expires_at,
                last_verified_at: r.last_verified_at,
                last_error_code: r.last_error_code,
                created_by_user_id: r.created_by_user_id,
                created_at: r.created_at,
                updated_at: r.updated_at,
            })
            .collect())
    }

    pub async fn apply_rotated_connection_secrets(
        &self,
        updates: &[RotatedConnectionSecret],
    ) -> Result<usize, StorageError> {
        let now = now_rfc3339()?;
        let mut tx = self.pool().begin().await?;
        let mut count = 0usize;

        for item in updates {
            let res = sqlx::query!(
                r#"
                UPDATE provider_connections
                SET key_id = ?2,
                    encrypted_secret = ?3,
                    encrypted_refresh_token = ?4,
                    updated_at = ?5
                WHERE id = ?1
                "#,
                item.id,
                item.new_key_id,
                item.new_encrypted_secret,
                item.new_encrypted_refresh_token,
                now
            )
            .execute(&mut *tx)
            .await?;
            if res.rows_affected() > 0 {
                count += 1;
            }
        }

        tx.commit().await?;
        Ok(count)
    }

    pub async fn update_provider_connection_status(
        &self,
        workspace_id: &str,
        provider_id: &str,
        status: &str,
        last_verified_at: Option<&str>,
        last_error_code: Option<&str>,
    ) -> Result<bool, StorageError> {
        let now = now_rfc3339()?;
        let res = sqlx::query!(
            r#"
            UPDATE provider_connections
            SET status = ?3,
                last_verified_at = COALESCE(?4, last_verified_at),
                last_error_code = ?5,
                updated_at = ?6
            WHERE workspace_id = ?1 AND provider_id = ?2
            "#,
            workspace_id,
            provider_id,
            status,
            last_verified_at,
            last_error_code,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(res.rows_affected() > 0)
    }

    /// Disconnects a provider inside a workspace atomically: wipes encrypted secrets, marks `revoked`,
    /// and removes discovered models for that connection.
    pub async fn disconnect_provider_connection(
        &self,
        workspace_id: &str,
        provider_id: &str,
    ) -> Result<bool, StorageError> {
        let now = now_rfc3339()?;
        let empty_blob: Vec<u8> = Vec::new();
        let mut tx = self.pool().begin().await?;

        let res = sqlx::query!(
            r#"
            UPDATE provider_connections
            SET status = 'revoked',
                encrypted_secret = ?3,
                encrypted_refresh_token = NULL,
                token_expires_at = NULL,
                last_error_code = NULL,
                updated_at = ?4
            WHERE workspace_id = ?1 AND provider_id = ?2 AND status != 'revoked'
            "#,
            workspace_id,
            provider_id,
            empty_blob,
            now
        )
        .execute(&mut *tx)
        .await?;

        sqlx::query!(
            "DELETE FROM provider_models WHERE workspace_id = ?1 AND provider_id = ?2",
            workspace_id,
            provider_id
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(res.rows_affected() > 0)
    }

    /// Atomically replaces discovered models for a `(workspace_id, provider_id)` connection.
    pub async fn replace_provider_models(
        &self,
        workspace_id: &str,
        provider_id: &str,
        models: &[UpsertProviderModel],
    ) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        let mut tx = self.pool().begin().await?;

        sqlx::query!(
            "DELETE FROM provider_models WHERE workspace_id = ?1 AND provider_id = ?2",
            workspace_id,
            provider_id
        )
        .execute(&mut *tx)
        .await?;

        for m in models {
            let enabled = i64::from(m.is_enabled);
            let available = i64::from(m.is_available);
            sqlx::query!(
                r#"
                INSERT INTO provider_models (
                    id, workspace_id, provider_id, connection_id, model_id, display_name,
                    context_window, max_input_tokens, max_output_tokens, capabilities_json,
                    is_enabled, is_available, last_verified_at, created_at, updated_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?14)
                "#,
                m.id,
                m.workspace_id,
                m.provider_id,
                m.connection_id,
                m.model_id,
                m.display_name,
                m.context_window,
                m.max_input_tokens,
                m.max_output_tokens,
                m.capabilities_json,
                enabled,
                available,
                m.last_verified_at,
                now
            )
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    pub async fn list_provider_models_in_workspace(
        &self,
        workspace_id: &str,
        provider_id: Option<&str>,
    ) -> Result<Vec<ProviderModelRecord>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT id, workspace_id, provider_id, connection_id, model_id, display_name,
                   context_window, max_input_tokens, max_output_tokens, capabilities_json,
                   is_enabled, is_available, last_verified_at, created_at, updated_at
            FROM provider_models
            WHERE workspace_id = ?1 AND (?2 IS NULL OR provider_id = ?2)
            ORDER BY provider_id ASC, model_id ASC
            "#,
            workspace_id,
            provider_id
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ProviderModelRecord {
                id: r.id,
                workspace_id: r.workspace_id,
                provider_id: r.provider_id,
                connection_id: r.connection_id,
                model_id: r.model_id,
                display_name: r.display_name,
                context_window: r.context_window,
                max_input_tokens: r.max_input_tokens,
                max_output_tokens: r.max_output_tokens,
                capabilities_json: r.capabilities_json,
                is_enabled: r.is_enabled != 0,
                is_available: r.is_available != 0,
                last_verified_at: r.last_verified_at,
                created_at: r.created_at,
                updated_at: r.updated_at,
            })
            .collect())
    }

    /// Persists a single-use OAuth state record with encrypted PKCE verifier.
    pub async fn create_oauth_state(&self, input: &NewOAuthState) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO oauth_states (
                id, workspace_id, user_id, provider_id, state_hash, redirect_uri,
                scopes_json, key_id, encrypted_pkce_verifier, expires_at, consumed_at, created_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11)
            "#,
            input.id,
            input.workspace_id,
            input.user_id,
            input.provider_id,
            input.state_hash,
            input.redirect_uri,
            input.scopes_json,
            input.key_id,
            input.encrypted_pkce_verifier,
            input.expires_at,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    /// Atomically consumes a single-use OAuth state matching `(provider_id, state_hash)`.
    /// Returns `None` if unknown, mismatched provider, or already consumed (prevents replay!).
    pub async fn consume_oauth_state(
        &self,
        provider_id: &str,
        state_hash: &str,
    ) -> Result<Option<OAuthStateRecord>, StorageError> {
        let now = now_rfc3339()?;
        let mut tx = self.pool().begin().await?;

        let update = sqlx::query!(
            r#"
            UPDATE oauth_states
            SET consumed_at = ?3
            WHERE provider_id = ?1 AND state_hash = ?2 AND consumed_at IS NULL
            "#,
            provider_id,
            state_hash,
            now
        )
        .execute(&mut *tx)
        .await?;

        if update.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(None);
        }

        let row = sqlx::query!(
            r#"
            SELECT id, workspace_id, user_id, provider_id, state_hash, redirect_uri,
                   scopes_json, key_id, encrypted_pkce_verifier, expires_at, consumed_at, created_at
            FROM oauth_states
            WHERE provider_id = ?1 AND state_hash = ?2
            LIMIT 1
            "#,
            provider_id,
            state_hash
        )
        .fetch_optional(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(row.map(|r| OAuthStateRecord {
            id: r.id,
            workspace_id: r.workspace_id,
            user_id: r.user_id,
            provider_id: r.provider_id,
            state_hash: r.state_hash,
            redirect_uri: r.redirect_uri,
            scopes_json: r.scopes_json,
            key_id: r.key_id,
            encrypted_pkce_verifier: r.encrypted_pkce_verifier,
            expires_at: r.expires_at,
            consumed_at: r.consumed_at,
            created_at: r.created_at,
        }))
    }
}
