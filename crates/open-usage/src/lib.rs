//! Request logging, provider attempt recording, and project-scoped usage aggregation for OPEN.

use open_core::{RequestAttemptId, RequestRecordId, UsageEventId};
use open_provider::{TokenUsage, UsageStatus};
use open_storage::{
    Database, NewRequestAttempt, NewRequestLog, NewUsageEvent, RequestLogRecord, StorageError,
    UsageBreakdownRow, UsageSummaryRow,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UsageError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
}

/// High-level execution record submitted by the gateway after a completion or stream ends.
/// Prompts and response bodies are intentionally excluded from logs by default (PRD Section 15).
#[derive(Debug, Clone)]
pub struct GatewayExecutionRecord {
    pub request_id: String,
    pub workspace_id: String,
    pub project_id: String,
    pub api_key_id: Option<String>,
    pub conversation_id: Option<String>,
    pub requested_model: String,
    pub resolved_provider_id: Option<String>,
    pub resolved_model_id: Option<String>,
    pub stream: bool,
    pub status: RequestOutcomeStatus,
    pub error_code: Option<String>,
    pub http_status: u16,
    pub duration_ms: u64,
    pub attempts: Vec<AttemptOutcomeRecord>,
    pub usage: Option<TokenUsage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcomeStatus {
    Succeeded,
    Failed,
    Cancelled,
}

impl RequestOutcomeStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    Succeeded,
    Failed,
    StreamInterrupted,
}

impl AttemptOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::StreamInterrupted => "stream_interrupted",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AttemptOutcomeRecord {
    pub attempt_number: u32,
    pub provider_id: String,
    pub model_id: String,
    pub outcome: AttemptOutcome,
    pub error_code: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageSummaryResponse {
    pub workspace_id: String,
    pub project_id: String,
    pub summary: UsageSummaryRow,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageBreakdownResponse {
    pub workspace_id: String,
    pub project_id: String,
    pub items: Vec<UsageBreakdownRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageRequestsResponse {
    pub workspace_id: String,
    pub project_id: String,
    pub requests: Vec<RequestLogRecord>,
}

/// Service recording gateway requests/attempts/usage and serving project-scoped usage queries.
pub struct UsageService;

impl UsageService {
    /// Atomically persists request metadata, attempt rows, and usage metadata (preserving `UNKNOWN`
    /// as `NULL` rather than `0` per PRD Sections 11 & 13).
    pub async fn record_execution(
        db: &Database,
        rec: &GatewayExecutionRecord,
    ) -> Result<String, UsageError> {
        let req_record_id = RequestRecordId::generate().as_str().to_owned();

        let new_req = NewRequestLog {
            id: req_record_id.clone(),
            request_id: rec.request_id.clone(),
            workspace_id: rec.workspace_id.clone(),
            project_id: rec.project_id.clone(),
            api_key_id: rec.api_key_id.clone(),
            conversation_id: rec.conversation_id.clone(),
            requested_model: rec.requested_model.clone(),
            resolved_provider_id: rec.resolved_provider_id.clone(),
            resolved_model_id: rec.resolved_model_id.clone(),
            stream: rec.stream,
            status: rec.status.as_str().to_owned(),
            error_code: rec.error_code.clone(),
            http_status: i64::from(rec.http_status),
            duration_ms: i64::try_from(rec.duration_ms).unwrap_or(i64::MAX),
        };

        let attempts: Vec<NewRequestAttempt> = rec
            .attempts
            .iter()
            .map(|a| NewRequestAttempt {
                id: RequestAttemptId::generate().as_str().to_owned(),
                request_record_id: req_record_id.clone(),
                workspace_id: rec.workspace_id.clone(),
                project_id: rec.project_id.clone(),
                attempt_number: i64::from(a.attempt_number),
                provider_id: a.provider_id.clone(),
                model_id: a.model_id.clone(),
                outcome: a.outcome.as_str().to_owned(),
                error_code: a.error_code.clone(),
                duration_ms: i64::try_from(a.duration_ms).unwrap_or(i64::MAX),
            })
            .collect();

        let usage_event = match (
            rec.resolved_provider_id.as_ref(),
            rec.resolved_model_id.as_ref(),
            rec.usage.as_ref(),
        ) {
            (Some(provider_id), Some(model_id), Some(usage)) => {
                let (usage_status_str, prompt, completion, total) = match usage.status {
                    UsageStatus::Reported => (
                        "reported",
                        usage.prompt_tokens.map(i64::from),
                        usage.completion_tokens.map(i64::from),
                        usage.total_tokens.map(i64::from),
                    ),
                    UsageStatus::Estimated => (
                        "estimated",
                        usage.prompt_tokens.map(i64::from),
                        usage.completion_tokens.map(i64::from),
                        usage.total_tokens.map(i64::from),
                    ),
                    // Never store or report UNKNOWN token counts as 0 (PRD Sections 11 & 13).
                    UsageStatus::Unknown => ("unknown", None, None, None),
                };

                Some(NewUsageEvent {
                    id: UsageEventId::generate().as_str().to_owned(),
                    request_record_id: req_record_id.clone(),
                    workspace_id: rec.workspace_id.clone(),
                    project_id: rec.project_id.clone(),
                    api_key_id: rec.api_key_id.clone(),
                    provider_id: provider_id.clone(),
                    model_id: model_id.clone(),
                    usage_status: usage_status_str.to_owned(),
                    prompt_tokens: prompt,
                    completion_tokens: completion,
                    total_tokens: total,
                })
            }
            _ => None,
        };

        db.record_gateway_execution(&new_req, &attempts, usage_event.as_ref())
            .await?;

        Ok(req_record_id)
    }

    pub async fn get_summary(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<UsageSummaryResponse, UsageError> {
        let summary = db
            .get_usage_summary_for_project(workspace_id, project_id)
            .await?;
        Ok(UsageSummaryResponse {
            workspace_id: workspace_id.to_owned(),
            project_id: project_id.to_owned(),
            summary,
        })
    }

    pub async fn get_by_provider(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<UsageBreakdownResponse, UsageError> {
        let items = db
            .get_usage_by_provider_for_project(workspace_id, project_id)
            .await?;
        Ok(UsageBreakdownResponse {
            workspace_id: workspace_id.to_owned(),
            project_id: project_id.to_owned(),
            items,
        })
    }

    pub async fn get_by_model(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<UsageBreakdownResponse, UsageError> {
        let items = db
            .get_usage_by_model_for_project(workspace_id, project_id)
            .await?;
        Ok(UsageBreakdownResponse {
            workspace_id: workspace_id.to_owned(),
            project_id: project_id.to_owned(),
            items,
        })
    }

    pub async fn list_requests(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        limit: i64,
        offset: i64,
    ) -> Result<UsageRequestsResponse, UsageError> {
        let requests = db
            .list_requests_for_project(workspace_id, project_id, limit, offset)
            .await?;
        Ok(UsageRequestsResponse {
            workspace_id: workspace_id.to_owned(),
            project_id: project_id.to_owned(),
            requests,
        })
    }
}

#[cfg(test)]
mod tests {
    use open_config::StorageConfig;
    use open_identity::{IdentityService, SetupRequest};
    use open_security::{KeyRing, MasterKey, MasterKeySource};
    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn aggregates_usage_per_project_and_keeps_unknown_as_none() {
        let tmp = TempDir::new().ok();
        assert!(tmp.is_some());
        let Some(tmp) = tmp else {
            return;
        };

        let db = Database::connect_and_migrate(&StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            database_path: None,
            max_connections: 4,
            busy_timeout_ms: 5_000,
        })
        .await;
        assert!(db.is_ok());
        let Ok(db) = db else {
            return;
        };

        let key = MasterKey::generate("v1").ok();
        assert!(key.is_some());
        let Some(key) = key else {
            return;
        };
        let ring = KeyRing::from_single(key, MasterKeySource::InMemory);
        let setup = IdentityService::bootstrap_setup(
            &db,
            &ring,
            SetupRequest {
                username: "admin".to_owned(),
                email: None,
                workspace_name: "Default".to_owned(),
                project_name: "Project A".to_owned(),
            },
            "strong-usage-test-password",
        )
        .await;
        assert!(setup.is_ok());
        let Ok(setup) = setup else {
            return;
        };

        let proj_b =
            IdentityService::create_project(&db, &setup.workspace.id, "proj-b", "Project B").await;
        assert!(proj_b.is_ok());
        let Ok(proj_b) = proj_b else {
            return;
        };

        // Record an UNKNOWN usage event on Project A.
        let r1 = UsageService::record_execution(
            &db,
            &GatewayExecutionRecord {
                request_id: "req-unknown-1".to_owned(),
                workspace_id: setup.workspace.id.clone(),
                project_id: setup.project.id.clone(),
                api_key_id: None,
                conversation_id: None,
                requested_model: "mock/m1".to_owned(),
                resolved_provider_id: Some("mock".to_owned()),
                resolved_model_id: Some("m1".to_owned()),
                stream: false,
                status: RequestOutcomeStatus::Succeeded,
                error_code: None,
                http_status: 200,
                duration_ms: 15,
                attempts: vec![AttemptOutcomeRecord {
                    attempt_number: 1,
                    provider_id: "mock".to_owned(),
                    model_id: "m1".to_owned(),
                    outcome: AttemptOutcome::Succeeded,
                    error_code: None,
                    duration_ms: 15,
                }],
                usage: Some(TokenUsage {
                    prompt_tokens: None,
                    completion_tokens: None,
                    total_tokens: None,
                    status: UsageStatus::Unknown,
                }),
            },
        )
        .await;
        assert!(r1.is_ok());

        let summary_a =
            UsageService::get_summary(&db, &setup.workspace.id, &setup.project.id).await;
        assert!(summary_a.is_ok());
        if let Ok(s) = summary_a {
            assert_eq!(s.summary.total_requests, 1);
            assert_eq!(s.summary.unknown_events, 1);
            // UNKNOWN must remain None, never 0!
            assert_eq!(s.summary.total_tokens, None);
        }

        // Record a REPORTED usage event on Project B; Project A must remain isolated.
        let r2 = UsageService::record_execution(
            &db,
            &GatewayExecutionRecord {
                request_id: "req-reported-1".to_owned(),
                workspace_id: setup.workspace.id.clone(),
                project_id: proj_b.id.clone(),
                api_key_id: None,
                conversation_id: None,
                requested_model: "mock/m2".to_owned(),
                resolved_provider_id: Some("mock".to_owned()),
                resolved_model_id: Some("m2".to_owned()),
                stream: true,
                status: RequestOutcomeStatus::Succeeded,
                error_code: None,
                http_status: 200,
                duration_ms: 25,
                attempts: vec![],
                usage: Some(TokenUsage {
                    prompt_tokens: Some(12),
                    completion_tokens: Some(8),
                    total_tokens: Some(20),
                    status: UsageStatus::Reported,
                }),
            },
        )
        .await;
        assert!(r2.is_ok());

        let summary_b = UsageService::get_summary(&db, &setup.workspace.id, &proj_b.id).await;
        assert!(summary_b.is_ok());
        if let Ok(s) = summary_b {
            assert_eq!(s.summary.total_requests, 1);
            assert_eq!(s.summary.reported_events, 1);
            assert_eq!(s.summary.total_tokens, Some(20));
        }

        let reqs_a =
            UsageService::list_requests(&db, &setup.workspace.id, &setup.project.id, 10, 0).await;
        assert!(reqs_a.is_ok());
        if let Ok(r) = reqs_a {
            assert_eq!(r.requests.len(), 1);
            assert_eq!(r.requests[0].request_id, "req-unknown-1");
        }

        db.close().await;
    }
}
