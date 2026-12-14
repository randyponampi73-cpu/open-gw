use serde::{Deserialize, Serialize};

use crate::db::now_rfc3339;
use crate::{Database, StorageError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestLogRecord {
    pub id: String,
    pub request_id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub api_key_id: Option<String>,
    pub conversation_id: Option<String>,
    pub requested_model: String,
    pub resolved_provider_id: Option<String>,
    pub resolved_model_id: Option<String>,
    pub stream: bool,
    pub status: String,
    pub error_code: Option<String>,
    pub http_status: i64,
    pub duration_ms: i64,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct NewRequestLog {
    pub id: String,
    pub request_id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub api_key_id: Option<String>,
    pub conversation_id: Option<String>,
    pub requested_model: String,
    pub resolved_provider_id: Option<String>,
    pub resolved_model_id: Option<String>,
    pub stream: bool,
    pub status: String,
    pub error_code: Option<String>,
    pub http_status: i64,
    pub duration_ms: i64,
}

#[derive(Debug, Clone)]
pub struct NewRequestAttempt {
    pub id: String,
    pub request_record_id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub attempt_number: i64,
    pub provider_id: String,
    pub model_id: String,
    pub outcome: String,
    pub error_code: Option<String>,
    pub duration_ms: i64,
}

#[derive(Debug, Clone)]
pub struct NewUsageEvent {
    pub id: String,
    pub request_record_id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub api_key_id: Option<String>,
    pub provider_id: String,
    pub model_id: String,
    pub usage_status: String,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
}

/// Aggregated usage summary strictly scoped to `(workspace_id, project_id)`.
/// Token totals are `Option<i64>` so `UNKNOWN` usage is never misrepresented as `0` (PRD Section 11 & 13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSummaryRow {
    pub total_requests: i64,
    pub succeeded_requests: i64,
    pub failed_requests: i64,
    pub cancelled_requests: i64,
    pub reported_events: i64,
    pub estimated_events: i64,
    pub unknown_events: i64,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBreakdownRow {
    pub key: String,
    pub event_count: i64,
    pub reported_events: i64,
    pub estimated_events: i64,
    pub unknown_events: i64,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub total_tokens: Option<i64>,
}

impl Database {
    /// Atomically persists a completed/failed/cancelled gateway request, its provider attempt(s),
    /// and an optional usage event inside a single SQLite transaction.
    pub async fn record_gateway_execution(
        &self,
        req: &NewRequestLog,
        attempts: &[NewRequestAttempt],
        usage: Option<&NewUsageEvent>,
    ) -> Result<(), StorageError> {
        let now = now_rfc3339()?;
        let stream_int = i64::from(req.stream);
        let mut tx = self.pool().begin().await?;

        sqlx::query!(
            r#"
            INSERT INTO requests (
                id, request_id, workspace_id, project_id, api_key_id, conversation_id,
                requested_model, resolved_provider_id, resolved_model_id, stream,
                status, error_code, http_status, duration_ms, created_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            "#,
            req.id,
            req.request_id,
            req.workspace_id,
            req.project_id,
            req.api_key_id,
            req.conversation_id,
            req.requested_model,
            req.resolved_provider_id,
            req.resolved_model_id,
            stream_int,
            req.status,
            req.error_code,
            req.http_status,
            req.duration_ms,
            now
        )
        .execute(&mut *tx)
        .await?;

        for att in attempts {
            sqlx::query!(
                r#"
                INSERT INTO request_attempts (
                    id, request_record_id, workspace_id, project_id, attempt_number,
                    provider_id, model_id, outcome, error_code, duration_ms, created_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                "#,
                att.id,
                att.request_record_id,
                att.workspace_id,
                att.project_id,
                att.attempt_number,
                att.provider_id,
                att.model_id,
                att.outcome,
                att.error_code,
                att.duration_ms,
                now
            )
            .execute(&mut *tx)
            .await?;
        }

        if let Some(u) = usage {
            sqlx::query!(
                r#"
                INSERT INTO usage_events (
                    id, request_record_id, workspace_id, project_id, api_key_id,
                    provider_id, model_id, usage_status,
                    prompt_tokens, completion_tokens, total_tokens, created_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                "#,
                u.id,
                u.request_record_id,
                u.workspace_id,
                u.project_id,
                u.api_key_id,
                u.provider_id,
                u.model_id,
                u.usage_status,
                u.prompt_tokens,
                u.completion_tokens,
                u.total_tokens,
                now
            )
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;
        Ok(())
    }

    /// Computes project-scoped usage summary without turning `UNKNOWN` token counts into `0`.
    pub async fn get_usage_summary_for_project(
        &self,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<UsageSummaryRow, StorageError> {
        let req_row = sqlx::query!(
            r#"
            SELECT
                COUNT(*) AS total_requests,
                COALESCE(SUM(CASE WHEN status = 'succeeded' THEN 1 ELSE 0 END), 0) AS succeeded_requests,
                COALESCE(SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END), 0) AS failed_requests,
                COALESCE(SUM(CASE WHEN status = 'cancelled' THEN 1 ELSE 0 END), 0) AS cancelled_requests
            FROM requests
            WHERE workspace_id = ?1 AND project_id = ?2
            "#,
            workspace_id,
            project_id
        )
        .fetch_one(self.pool())
        .await?;

        let usage_row = sqlx::query!(
            r#"
            SELECT
                COALESCE(SUM(CASE WHEN usage_status = 'reported' THEN 1 ELSE 0 END), 0) AS reported_events,
                COALESCE(SUM(CASE WHEN usage_status = 'estimated' THEN 1 ELSE 0 END), 0) AS estimated_events,
                COALESCE(SUM(CASE WHEN usage_status = 'unknown' THEN 1 ELSE 0 END), 0) AS unknown_events,
                SUM(prompt_tokens) AS prompt_tokens,
                SUM(completion_tokens) AS completion_tokens,
                SUM(total_tokens) AS total_tokens
            FROM usage_events
            WHERE workspace_id = ?1 AND project_id = ?2
            "#,
            workspace_id,
            project_id
        )
        .fetch_one(self.pool())
        .await?;

        Ok(UsageSummaryRow {
            total_requests: req_row.total_requests,
            succeeded_requests: req_row.succeeded_requests,
            failed_requests: req_row.failed_requests,
            cancelled_requests: req_row.cancelled_requests,
            reported_events: usage_row.reported_events,
            estimated_events: usage_row.estimated_events,
            unknown_events: usage_row.unknown_events,
            prompt_tokens: usage_row.prompt_tokens,
            completion_tokens: usage_row.completion_tokens,
            total_tokens: usage_row.total_tokens,
        })
    }

    pub async fn get_usage_by_provider_for_project(
        &self,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<Vec<UsageBreakdownRow>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT
                provider_id AS key,
                COUNT(*) AS event_count,
                COALESCE(SUM(CASE WHEN usage_status = 'reported' THEN 1 ELSE 0 END), 0) AS reported_events,
                COALESCE(SUM(CASE WHEN usage_status = 'estimated' THEN 1 ELSE 0 END), 0) AS estimated_events,
                COALESCE(SUM(CASE WHEN usage_status = 'unknown' THEN 1 ELSE 0 END), 0) AS unknown_events,
                SUM(prompt_tokens) AS prompt_tokens,
                SUM(completion_tokens) AS completion_tokens,
                SUM(total_tokens) AS total_tokens
            FROM usage_events
            WHERE workspace_id = ?1 AND project_id = ?2
            GROUP BY provider_id
            ORDER BY event_count DESC, provider_id ASC
            "#,
            workspace_id,
            project_id
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| UsageBreakdownRow {
                key: r.key,
                event_count: r.event_count,
                reported_events: r.reported_events,
                estimated_events: r.estimated_events,
                unknown_events: r.unknown_events,
                prompt_tokens: r.prompt_tokens,
                completion_tokens: r.completion_tokens,
                total_tokens: r.total_tokens,
            })
            .collect())
    }

    pub async fn get_usage_by_model_for_project(
        &self,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<Vec<UsageBreakdownRow>, StorageError> {
        let rows = sqlx::query!(
            r#"
            SELECT
                model_id AS key,
                COUNT(*) AS event_count,
                COALESCE(SUM(CASE WHEN usage_status = 'reported' THEN 1 ELSE 0 END), 0) AS reported_events,
                COALESCE(SUM(CASE WHEN usage_status = 'estimated' THEN 1 ELSE 0 END), 0) AS estimated_events,
                COALESCE(SUM(CASE WHEN usage_status = 'unknown' THEN 1 ELSE 0 END), 0) AS unknown_events,
                SUM(prompt_tokens) AS prompt_tokens,
                SUM(completion_tokens) AS completion_tokens,
                SUM(total_tokens) AS total_tokens
            FROM usage_events
            WHERE workspace_id = ?1 AND project_id = ?2
            GROUP BY model_id
            ORDER BY event_count DESC, model_id ASC
            "#,
            workspace_id,
            project_id
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| UsageBreakdownRow {
                key: r.key,
                event_count: r.event_count,
                reported_events: r.reported_events,
                estimated_events: r.estimated_events,
                unknown_events: r.unknown_events,
                prompt_tokens: r.prompt_tokens,
                completion_tokens: r.completion_tokens,
                total_tokens: r.total_tokens,
            })
            .collect())
    }

    /// Lists paginated gateway request logs strictly scoped to `(workspace_id, project_id)`.
    pub async fn list_requests_for_project(
        &self,
        workspace_id: &str,
        project_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<RequestLogRecord>, StorageError> {
        let clamped_limit = limit.clamp(1, 200);
        let clamped_offset = offset.max(0);
        let rows = sqlx::query!(
            r#"
            SELECT id, request_id, workspace_id, project_id, api_key_id, conversation_id,
                   requested_model, resolved_provider_id, resolved_model_id, stream,
                   status, error_code, http_status, duration_ms, created_at
            FROM requests
            WHERE workspace_id = ?1 AND project_id = ?2
            ORDER BY created_at DESC
            LIMIT ?3 OFFSET ?4
            "#,
            workspace_id,
            project_id,
            clamped_limit,
            clamped_offset
        )
        .fetch_all(self.pool())
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| RequestLogRecord {
                id: r.id,
                request_id: r.request_id,
                workspace_id: r.workspace_id,
                project_id: r.project_id,
                api_key_id: r.api_key_id,
                conversation_id: r.conversation_id,
                requested_model: r.requested_model,
                resolved_provider_id: r.resolved_provider_id,
                resolved_model_id: r.resolved_model_id,
                stream: r.stream != 0,
                status: r.status,
                error_code: r.error_code,
                http_status: r.http_status,
                duration_ms: r.duration_ms,
                created_at: r.created_at,
            })
            .collect())
    }
}
