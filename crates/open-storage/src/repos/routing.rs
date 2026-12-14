use serde::{Deserialize, Serialize};

use crate::db::now_rfc3339;
use crate::{Database, StorageError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingPolicyRecord {
    pub id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub name: String,
    pub mode: String,
    pub targets_json: String,
    pub max_retries: i64,
    pub cooldown_secs: i64,
    pub is_active: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct UpsertRoutingPolicy {
    pub id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub name: String,
    pub mode: String,
    pub targets_json: String,
    pub max_retries: i64,
    pub cooldown_secs: i64,
    pub is_active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCooldownRecord {
    pub workspace_id: String,
    pub provider_id: String,
    pub model_id: String,
    pub state: String,
    pub consecutive_failures: i64,
    pub cooldown_until: Option<String>,
    pub last_failure_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_error_code: Option<String>,
    pub last_latency_ms: Option<i64>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyKeyRecord {
    pub workspace_id: String,
    pub project_id: String,
    pub key_hash: String,
    pub request_fingerprint: String,
    pub status_code: i64,
    pub response_body_json: String,
    pub expires_at: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewIdempotencyKey {
    pub workspace_id: String,
    pub project_id: String,
    pub key_hash: String,
    pub request_fingerprint: String,
    pub status_code: i64,
    pub response_body_json: String,
    pub expires_at: String,
}

impl Database {
    /// Upserts a routing policy for `(workspace_id, project_id, name)`. When `is_active` is true,
    /// deactivates other policies in the same project atomically.
    pub async fn upsert_routing_policy(
        &self,
        input: &UpsertRoutingPolicy,
    ) -> Result<RoutingPolicyRecord, StorageError> {
        let now = now_rfc3339()?;
        let active_int = i64::from(input.is_active);
        let mut tx = self.pool().begin().await?;

        if input.is_active {
            sqlx::query!(
                r#"
                UPDATE routing_policies
                SET is_active = 0, updated_at = ?3
                WHERE workspace_id = ?1 AND project_id = ?2 AND name != ?4
                "#,
                input.workspace_id,
                input.project_id,
                now,
                input.name
            )
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query!(
            r#"
            INSERT INTO routing_policies (
                id, workspace_id, project_id, name, mode, targets_json,
                max_retries, cooldown_secs, is_active, created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)
            ON CONFLICT(workspace_id, project_id, name) DO UPDATE SET
                mode = excluded.mode,
                targets_json = excluded.targets_json,
                max_retries = excluded.max_retries,
                cooldown_secs = excluded.cooldown_secs,
                is_active = excluded.is_active,
                updated_at = excluded.updated_at
            "#,
            input.id,
            input.workspace_id,
            input.project_id,
            input.name,
            input.mode,
            input.targets_json,
            input.max_retries,
            input.cooldown_secs,
            active_int,
            now
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        self.find_routing_policy_by_name(&input.workspace_id, &input.project_id, &input.name)
            .await?
            .ok_or_else(|| {
                StorageError::Invariant(
                    "routing policy missing immediately after upsert".to_owned(),
                )
            })
    }

    pub async fn find_routing_policy_by_name(
        &self,
        workspace_id: &str,
        project_id: &str,
        name: &str,
    ) -> Result<Option<RoutingPolicyRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, workspace_id, project_id, name, mode, targets_json,
                   max_retries, cooldown_secs, is_active, created_at, updated_at
            FROM routing_policies
            WHERE workspace_id = ?1 AND project_id = ?2 AND name = ?3
            LIMIT 1
            "#,
            workspace_id,
            project_id,
            name
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| RoutingPolicyRecord {
            id: r.id,
            workspace_id: r.workspace_id,
            project_id: r.project_id,
            name: r.name,
            mode: r.mode,
            targets_json: r.targets_json,
            max_retries: r.max_retries,
            cooldown_secs: r.cooldown_secs,
            is_active: r.is_active != 0,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }))
    }

    pub async fn get_active_routing_policy_for_project(
        &self,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<Option<RoutingPolicyRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT id, workspace_id, project_id, name, mode, targets_json,
                   max_retries, cooldown_secs, is_active, created_at, updated_at
            FROM routing_policies
            WHERE workspace_id = ?1 AND project_id = ?2 AND is_active = 1
            ORDER BY updated_at DESC
            LIMIT 1
            "#,
            workspace_id,
            project_id
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| RoutingPolicyRecord {
            id: r.id,
            workspace_id: r.workspace_id,
            project_id: r.project_id,
            name: r.name,
            mode: r.mode,
            targets_json: r.targets_json,
            max_retries: r.max_retries,
            cooldown_secs: r.cooldown_secs,
            is_active: r.is_active != 0,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }))
    }

    pub async fn record_provider_cooldown_success(
        &self,
        workspace_id: &str,
        provider_id: &str,
        model_id: &str,
        latency_ms: i64,
    ) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO provider_cooldowns (
                workspace_id, provider_id, model_id, state, consecutive_failures,
                cooldown_until, last_failure_at, last_success_at, last_error_code,
                last_latency_ms, updated_at
            )
            VALUES (?1, ?2, ?3, 'healthy', 0, NULL, NULL, ?4, NULL, ?5, ?4)
            ON CONFLICT(workspace_id, provider_id, model_id) DO UPDATE SET
                state = 'healthy',
                consecutive_failures = 0,
                cooldown_until = NULL,
                last_success_at = excluded.last_success_at,
                last_error_code = NULL,
                last_latency_ms = excluded.last_latency_ms,
                updated_at = excluded.updated_at
            "#,
            workspace_id,
            provider_id,
            model_id,
            now,
            latency_ms
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn record_provider_cooldown_failure(
        &self,
        workspace_id: &str,
        provider_id: &str,
        model_id: &str,
        error_code: &str,
        cooldown_until: Option<&str>,
    ) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        let state = if cooldown_until.is_some() {
            "cooldown"
        } else {
            "healthy"
        };
        sqlx::query!(
            r#"
            INSERT INTO provider_cooldowns (
                workspace_id, provider_id, model_id, state, consecutive_failures,
                cooldown_until, last_failure_at, last_success_at, last_error_code,
                last_latency_ms, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, NULL, ?7, NULL, ?6)
            ON CONFLICT(workspace_id, provider_id, model_id) DO UPDATE SET
                state = excluded.state,
                consecutive_failures = provider_cooldowns.consecutive_failures + 1,
                cooldown_until = excluded.cooldown_until,
                last_failure_at = excluded.last_failure_at,
                last_error_code = excluded.last_error_code,
                updated_at = excluded.updated_at
            "#,
            workspace_id,
            provider_id,
            model_id,
            state,
            cooldown_until,
            now,
            error_code
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }

    pub async fn list_provider_cooldowns_in_workspace(
        &self,
        workspace_id: &str,
    ) -> Result<Vec<ProviderCooldownRecord>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT workspace_id, provider_id, model_id, state, consecutive_failures,
                   cooldown_until, last_failure_at, last_success_at, last_error_code,
                   last_latency_ms, updated_at
            FROM provider_cooldowns
            WHERE workspace_id = ?1
            ORDER BY provider_id ASC, model_id ASC
            "#,
            workspace_id
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ProviderCooldownRecord {
                workspace_id: r.workspace_id,
                provider_id: r.provider_id,
                model_id: r.model_id,
                state: r.state,
                consecutive_failures: r.consecutive_failures,
                cooldown_until: r.cooldown_until,
                last_failure_at: r.last_failure_at,
                last_success_at: r.last_success_at,
                last_error_code: r.last_error_code,
                last_latency_ms: r.last_latency_ms,
                updated_at: r.updated_at,
            })
            .collect())
    }

    pub async fn find_idempotency_key(
        &self,
        workspace_id: &str,
        project_id: &str,
        key_hash: &str,
    ) -> Result<Option<IdempotencyKeyRecord>, StorageError> {
        let row = sqlx::query!(
            r#"
            SELECT workspace_id, project_id, key_hash, request_fingerprint,
                   status_code, response_body_json, expires_at, created_at
            FROM idempotency_keys
            WHERE workspace_id = ?1 AND project_id = ?2 AND key_hash = ?3
            LIMIT 1
            "#,
            workspace_id,
            project_id,
            key_hash
        )
        .fetch_optional(self.pool())
        .await?;

        Ok(row.map(|r| IdempotencyKeyRecord {
            workspace_id: r.workspace_id,
            project_id: r.project_id,
            key_hash: r.key_hash,
            request_fingerprint: r.request_fingerprint,
            status_code: r.status_code,
            response_body_json: r.response_body_json,
            expires_at: r.expires_at,
            created_at: r.created_at,
        }))
    }

    pub async fn store_idempotency_key(
        &self,
        input: &NewIdempotencyKey,
    ) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        sqlx::query!(
            r#"
            INSERT INTO idempotency_keys (
                workspace_id, project_id, key_hash, request_fingerprint,
                status_code, response_body_json, expires_at, created_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(workspace_id, project_id, key_hash) DO UPDATE SET
                request_fingerprint = excluded.request_fingerprint,
                status_code = excluded.status_code,
                response_body_json = excluded.response_body_json,
                expires_at = excluded.expires_at,
                created_at = excluded.created_at
            "#,
            input.workspace_id,
            input.project_id,
            input.key_hash,
            input.request_fingerprint,
            input.status_code,
            input.response_body_json,
            input.expires_at,
            now
        )
        .execute(self.pool())
        .await?;
        Ok(())
    }
}
