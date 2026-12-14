//! Routing policies (Manual & Priority), capability filtering, provider/model cooldowns,
//! bounded exponential backoff with jitter, strict fallback eligibility (PRD Section 8),
//! explainable routing decisions, and request idempotency (`Idempotency-Key`).

use std::collections::HashMap;
use std::time::Duration;

use open_core::RoutingPolicyId;
use open_provider::{
    CanonicalCompletionRequest, ModelDescriptor, ProviderError, validate_model_capabilities,
};
use open_security::hash_token_sha256;
use open_storage::{
    Database, NewIdempotencyKey, ProviderCooldownRecord, RoutingPolicyRecord, StorageError,
    UpsertRoutingPolicy,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::{Duration as TimeDuration, OffsetDateTime};

const IDEMPOTENCY_TTL_SECS: i64 = 24 * 60 * 60;

#[derive(Debug, Error)]
pub enum RouterError {
    #[error("routing policy validation error: {0}")]
    Validation(String),

    #[error("idempotency key reused with a different request payload")]
    IdempotencyConflict,

    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
}

/// Supported MVP routing modes (PRD Section 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    Manual,
    Priority,
}

impl RoutingMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Priority => "priority",
        }
    }

    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "manual" => Some(Self::Manual),
            "priority" => Some(Self::Priority),
            _ => None,
        }
    }
}

/// Single ordered target inside a Priority routing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTarget {
    pub provider_id: String,
    pub model_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingPolicyConfig {
    pub name: String,
    pub mode: RoutingMode,
    pub targets: Vec<RouteTarget>,
    pub max_retries: u32,
    pub cooldown_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedCandidate {
    pub provider_id: String,
    pub model_id: String,
    pub reason: String,
}

/// Explainable routing decision returned in API metadata and structured logs (PRD Section 8.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingDecision {
    pub mode: RoutingMode,
    pub policy_name: Option<String>,
    pub selected_provider_id: String,
    pub selected_model_id: String,
    pub attempts: u32,
    pub fallback_used: bool,
    pub skipped: Vec<SkippedCandidate>,
    pub explanation: String,
}

/// Candidate descriptor passed into the router planner.
#[derive(Debug, Clone)]
pub struct RouteCandidate {
    pub provider_id: String,
    pub model_id: String,
    pub descriptor: ModelDescriptor,
}

/// Result of planning ordered candidates for a request.
#[derive(Debug, Clone)]
pub struct RoutePlan {
    pub mode: RoutingMode,
    pub policy_name: Option<String>,
    pub max_retries: u32,
    pub cooldown_secs: u64,
    pub candidates: Vec<RouteCandidate>,
    pub skipped: Vec<SkippedCandidate>,
}

/// Result of checking `Idempotency-Key` before execution.
#[derive(Debug, Clone)]
pub enum IdempotencyLookup {
    Miss,
    Replay {
        status_code: u16,
        response_body_json: String,
    },
}

pub struct RouterService;

impl RouterService {
    /// Persists or updates a project's active routing policy strictly within `(workspace_id, project_id)`.
    pub async fn upsert_policy(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        cfg: &RoutingPolicyConfig,
    ) -> Result<RoutingPolicyRecord, RouterError> {
        let name = cfg.name.trim();
        if name.is_empty() || name.chars().count() > 100 {
            return Err(RouterError::Validation(
                "Routing policy name must be between 1 and 100 characters".to_owned(),
            ));
        }
        if cfg.max_retries > 5 {
            return Err(RouterError::Validation(
                "max_retries must be between 0 and 5".to_owned(),
            ));
        }
        if cfg.cooldown_secs > 3600 {
            return Err(RouterError::Validation(
                "cooldown_secs must be between 0 and 3600".to_owned(),
            ));
        }

        let targets_json = serde_json::to_string(&cfg.targets)
            .map_err(|err| RouterError::Validation(err.to_string()))?;

        let record = db
            .upsert_routing_policy(&UpsertRoutingPolicy {
                id: RoutingPolicyId::generate().as_str().to_owned(),
                workspace_id: workspace_id.to_owned(),
                project_id: project_id.to_owned(),
                name: name.to_owned(),
                mode: cfg.mode.as_str().to_owned(),
                targets_json,
                max_retries: i64::from(cfg.max_retries),
                cooldown_secs: i64::try_from(cfg.cooldown_secs).unwrap_or(30),
                is_active: true,
            })
            .await?;

        Ok(record)
    }

    pub async fn get_active_policy(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
    ) -> Result<Option<RoutingPolicyConfig>, RouterError> {
        let rec = db
            .get_active_routing_policy_for_project(workspace_id, project_id)
            .await?;
        Ok(rec.map(record_to_config))
    }

    /// Builds an ordered, capability-verified, cooldown-aware execution plan.
    ///
    /// - When `requested_model == "open-auto"`, applies the project's active Priority policy
    ///   (or deterministic active model order if no policy is configured).
    /// - When an explicit model is requested, runs in Manual mode (no silent provider switching).
    pub fn plan_candidates(
        requested_model: &str,
        is_auto_alias: bool,
        active_candidates: &[RouteCandidate],
        policy: Option<&RoutingPolicyConfig>,
        cooldowns: &[ProviderCooldownRecord],
        canonical_req: &CanonicalCompletionRequest,
        now: OffsetDateTime,
    ) -> Result<RoutePlan, ProviderError> {
        let cooldown_map: HashMap<(&str, &str), &ProviderCooldownRecord> = cooldowns
            .iter()
            .map(|c| ((c.provider_id.as_str(), c.model_id.as_str()), c))
            .collect();

        let (mode, policy_name, max_retries, cooldown_secs, ordered) = if is_auto_alias {
            let max_retries = policy.map_or(1, |p| p.max_retries);
            let cooldown_secs = policy.map_or(30, |p| p.cooldown_secs);
            let policy_name = policy.map(|p| p.name.clone());
            let mut list: Vec<RouteCandidate> = Vec::new();

            if let Some(p) = policy
                && p.mode == RoutingMode::Priority
                && !p.targets.is_empty()
            {
                for target in &p.targets {
                    if let Some(found) = active_candidates.iter().find(|c| {
                        c.provider_id == target.provider_id && c.model_id == target.model_id
                    }) {
                        list.push(found.clone());
                    }
                }
            }

            // Append remaining active candidates in deterministic order if not already listed
            // (only when no explicit target list restricted the priority order).
            if list.is_empty() {
                list.extend(active_candidates.iter().cloned());
            }

            (
                RoutingMode::Priority,
                policy_name,
                max_retries,
                cooldown_secs,
                list,
            )
        } else {
            let max_retries = policy.map_or(0, |p| p.max_retries.min(2));
            let cooldown_secs = policy.map_or(30, |p| p.cooldown_secs);
            let matched = resolve_manual_candidate(requested_model, active_candidates)?;
            (
                RoutingMode::Manual,
                None,
                max_retries,
                cooldown_secs,
                vec![matched],
            )
        };

        if ordered.is_empty() {
            return Err(ProviderError::Unavailable(
                "No connected and enabled provider models are available".to_owned(),
            ));
        }

        let mut eligible: Vec<RouteCandidate> = Vec::new();
        let mut skipped: Vec<SkippedCandidate> = Vec::new();
        let mut capability_reject_reason: Option<String> = None;

        for cand in ordered {
            let mut probe_req = canonical_req.clone();
            probe_req.model_id = cand.model_id.clone();

            if let Err(cap_err) = validate_model_capabilities(&cand.descriptor, &probe_req) {
                if capability_reject_reason.is_none() {
                    capability_reject_reason = Some(cap_err.to_string());
                }
                skipped.push(SkippedCandidate {
                    provider_id: cand.provider_id,
                    model_id: cand.model_id,
                    reason: format!("capability unsupported: {cap_err}"),
                });
                continue;
            }

            if mode == RoutingMode::Priority
                && let Some(cd) = cooldown_map
                    .get(&(cand.provider_id.as_str(), cand.model_id.as_str()))
                    .copied()
                && is_cooldown_active(cd, now)
            {
                let reason = format!(
                    "in cooldown until {} (consecutive_failures={})",
                    cd.cooldown_until.as_deref().unwrap_or("unknown"),
                    cd.consecutive_failures
                );
                skipped.push(SkippedCandidate {
                    provider_id: cand.provider_id,
                    model_id: cand.model_id,
                    reason,
                });
                continue;
            }

            eligible.push(cand);
        }

        if eligible.is_empty() {
            if let Some(reason) = capability_reject_reason
                && skipped
                    .iter()
                    .all(|s| s.reason.starts_with("capability unsupported"))
            {
                return Err(ProviderError::CapabilityUnsupported(reason));
            }
            return Err(ProviderError::Unavailable(
                "All matching provider candidates are currently in cooldown or unavailable"
                    .to_owned(),
            ));
        }

        Ok(RoutePlan {
            mode,
            policy_name,
            max_retries,
            cooldown_secs,
            candidates: eligible,
            skipped,
        })
    }

    /// Computes bounded exponential backoff with deterministic jitter for transient retries.
    #[must_use]
    pub fn backoff_delay(retry_attempt: u32, jitter_seed: u64) -> Duration {
        let base_ms: u64 = 40u64.saturating_mul(1u64 << retry_attempt.min(4));
        let jitter_ms = jitter_seed % 25;
        Duration::from_millis((base_ms + jitter_ms).min(500))
    }

    /// Records provider success and clears any active cooldown state.
    pub async fn record_success(
        db: &Database,
        workspace_id: &str,
        provider_id: &str,
        model_id: &str,
        latency_ms: u64,
    ) -> Result<(), RouterError> {
        let lat = i64::try_from(latency_ms).unwrap_or(i64::MAX);
        db.record_provider_cooldown_success(workspace_id, provider_id, model_id, lat)
            .await?;
        Ok(())
    }

    /// Records provider failure; applies cooldown ONLY for fallback-eligible transient errors.
    pub async fn record_failure(
        db: &Database,
        workspace_id: &str,
        provider_id: &str,
        model_id: &str,
        error: &ProviderError,
        cooldown_secs: u64,
    ) -> Result<(), RouterError> {
        let cooldown_until = if error.is_fallback_eligible() && cooldown_secs > 0 {
            let secs = i64::try_from(cooldown_secs).unwrap_or(30);
            (OffsetDateTime::now_utc() + TimeDuration::seconds(secs))
                .format(&Rfc3339)
                .ok()
        } else {
            None
        };

        db.record_provider_cooldown_failure(
            workspace_id,
            provider_id,
            model_id,
            error.code(),
            cooldown_until.as_deref(),
        )
        .await?;
        Ok(())
    }

    /// Checks whether an `Idempotency-Key` already has a valid cached response in `(workspace_id, project_id)`.
    pub async fn lookup_idempotency(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        raw_key: &str,
        request_body: &[u8],
    ) -> Result<IdempotencyLookup, RouterError> {
        let key_hash = hash_token_sha256(raw_key.trim());
        let fingerprint = hash_token_sha256_bytes(request_body);

        let Some(rec) = db
            .find_idempotency_key(workspace_id, project_id, &key_hash)
            .await?
        else {
            return Ok(IdempotencyLookup::Miss);
        };

        if let Ok(exp) = OffsetDateTime::parse(&rec.expires_at, &Rfc3339)
            && exp <= OffsetDateTime::now_utc()
        {
            return Ok(IdempotencyLookup::Miss);
        }

        if rec.request_fingerprint != fingerprint {
            return Err(RouterError::IdempotencyConflict);
        }

        let status = u16::try_from(rec.status_code).unwrap_or(200);
        Ok(IdempotencyLookup::Replay {
            status_code: status,
            response_body_json: rec.response_body_json,
        })
    }

    /// Persists a completed non-streaming response under `Idempotency-Key` for 24h.
    pub async fn store_idempotency(
        db: &Database,
        workspace_id: &str,
        project_id: &str,
        raw_key: &str,
        request_body: &[u8],
        status_code: u16,
        response_body_json: &str,
    ) -> Result<(), RouterError> {
        let key_hash = hash_token_sha256(raw_key.trim());
        let fingerprint = hash_token_sha256_bytes(request_body);
        let expires_at = (OffsetDateTime::now_utc() + TimeDuration::seconds(IDEMPOTENCY_TTL_SECS))
            .format(&Rfc3339)
            .map_err(|err| RouterError::Validation(err.to_string()))?;

        db.store_idempotency_key(&NewIdempotencyKey {
            workspace_id: workspace_id.to_owned(),
            project_id: project_id.to_owned(),
            key_hash,
            request_fingerprint: fingerprint,
            status_code: i64::from(status_code),
            response_body_json: response_body_json.to_owned(),
            expires_at,
        })
        .await?;
        Ok(())
    }

    /// Formats a clear human-readable routing explanation (PRD Section 8.3).
    #[must_use]
    pub fn build_decision(
        plan: &RoutePlan,
        selected_provider_id: &str,
        selected_model_id: &str,
        attempts: u32,
        fallback_used: bool,
        extra_skipped: Vec<SkippedCandidate>,
    ) -> RoutingDecision {
        let mut all_skipped = plan.skipped.clone();
        all_skipped.extend(extra_skipped);

        let explanation = if all_skipped.is_empty() {
            format!(
                "{} routing selected {selected_provider_id}/{selected_model_id} on attempt {attempts}",
                plan.mode.as_str()
            )
        } else {
            let skipped_desc: Vec<String> = all_skipped
                .iter()
                .map(|s| format!("{}/{} ({})", s.provider_id, s.model_id, s.reason))
                .collect();
            format!(
                "{} routing selected {selected_provider_id}/{selected_model_id} after skipping: {}",
                plan.mode.as_str(),
                skipped_desc.join("; ")
            )
        };

        RoutingDecision {
            mode: plan.mode,
            policy_name: plan.policy_name.clone(),
            selected_provider_id: selected_provider_id.to_owned(),
            selected_model_id: selected_model_id.to_owned(),
            attempts,
            fallback_used,
            skipped: all_skipped,
            explanation,
        }
    }
}

/// Checks whether a cooldown record is currently active relative to `now` (auto-expires when elapsed).
#[must_use]
pub fn is_cooldown_active(rec: &ProviderCooldownRecord, now: OffsetDateTime) -> bool {
    if rec.state != "cooldown" {
        return false;
    }
    rec.cooldown_until
        .as_deref()
        .and_then(|ts| OffsetDateTime::parse(ts, &Rfc3339).ok())
        .is_some_and(|until| until > now)
}

fn resolve_manual_candidate(
    requested: &str,
    active: &[RouteCandidate],
) -> Result<RouteCandidate, ProviderError> {
    if let Some((prov, model)) = requested.split_once('/') {
        return active
            .iter()
            .find(|c| c.provider_id == prov && c.model_id == model)
            .cloned()
            .ok_or_else(|| {
                ProviderError::NotFound(format!(
                    "Model '{requested}' is not available on any connected provider"
                ))
            });
    }

    let matches: Vec<&RouteCandidate> = active.iter().filter(|c| c.model_id == requested).collect();
    match matches.as_slice() {
        [only] => Ok((*only).clone()),
        [] => Err(ProviderError::NotFound(format!(
            "Model '{requested}' is not available on any connected provider"
        ))),
        _ => Err(ProviderError::InvalidRequest(format!(
            "Model '{requested}' matches multiple connected providers; specify '<provider_id>/<model_id>'"
        ))),
    }
}

fn record_to_config(r: RoutingPolicyRecord) -> RoutingPolicyConfig {
    let targets = serde_json::from_str::<Vec<RouteTarget>>(&r.targets_json).unwrap_or_default();
    RoutingPolicyConfig {
        name: r.name,
        mode: RoutingMode::parse(&r.mode).unwrap_or(RoutingMode::Priority),
        targets,
        max_retries: u32::try_from(r.max_retries).unwrap_or(1),
        cooldown_secs: u64::try_from(r.cooldown_secs).unwrap_or(30),
    }
}

fn hash_token_sha256_bytes(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    hash_token_sha256(&text)
}

#[cfg(test)]
mod tests {
    use open_provider::{
        CanonicalMessage, CapabilitySupport, ContentPart, MessageMeta, MessageRole,
        ModelCapabilities,
    };

    use super::*;

    fn make_cand(provider: &str, model: &str, vision: CapabilitySupport) -> RouteCandidate {
        RouteCandidate {
            provider_id: provider.to_owned(),
            model_id: model.to_owned(),
            descriptor: ModelDescriptor {
                provider_id: provider.to_owned(),
                model_id: model.to_owned(),
                display_name: model.to_owned(),
                context_window: Some(8192),
                max_input_tokens: Some(6144),
                max_output_tokens: Some(2048),
                capabilities: ModelCapabilities {
                    streaming: CapabilitySupport::Supported,
                    vision,
                    tools: CapabilitySupport::Supported,
                    structured_output: CapabilitySupport::Supported,
                    system_message: CapabilitySupport::Supported,
                    multimodal: vision,
                },
                available: true,
                last_verified_at: Some("2026-12-14T00:00:00Z".to_owned()),
            },
        }
    }

    fn text_req() -> CanonicalCompletionRequest {
        CanonicalCompletionRequest {
            model_id: "open-auto".to_owned(),
            messages: vec![CanonicalMessage {
                role: MessageRole::User,
                parts: vec![ContentPart::Text {
                    text: "hello".to_owned(),
                }],
                meta: MessageMeta::default(),
            }],
            max_tokens: None,
            temperature: None,
            stream: false,
            require_tools: false,
            require_structured_output: false,
        }
    }

    #[test]
    fn priority_routing_skips_active_cooldown_and_auto_expires() {
        let now = OffsetDateTime::now_utc();
        let future = (now + TimeDuration::seconds(60))
            .format(&Rfc3339)
            .unwrap_or_default();
        let past = (now - TimeDuration::seconds(5))
            .format(&Rfc3339)
            .unwrap_or_default();

        let candidates = vec![
            make_cand("p1", "m1", CapabilitySupport::Unsupported),
            make_cand("p2", "m2", CapabilitySupport::Unsupported),
        ];
        let policy = RoutingPolicyConfig {
            name: "primary-first".to_owned(),
            mode: RoutingMode::Priority,
            targets: vec![
                RouteTarget {
                    provider_id: "p1".to_owned(),
                    model_id: "m1".to_owned(),
                },
                RouteTarget {
                    provider_id: "p2".to_owned(),
                    model_id: "m2".to_owned(),
                },
            ],
            max_retries: 1,
            cooldown_secs: 30,
        };

        let active_cd = vec![ProviderCooldownRecord {
            workspace_id: "ws_1".to_owned(),
            provider_id: "p1".to_owned(),
            model_id: "m1".to_owned(),
            state: "cooldown".to_owned(),
            consecutive_failures: 2,
            cooldown_until: Some(future),
            last_failure_at: None,
            last_success_at: None,
            last_error_code: Some("provider_rate_limited".to_owned()),
            last_latency_ms: None,
            updated_at: String::new(),
        }];

        let plan = RouterService::plan_candidates(
            "open-auto",
            true,
            &candidates,
            Some(&policy),
            &active_cd,
            &text_req(),
            now,
        );
        assert!(plan.is_ok());
        if let Ok(p) = plan {
            assert_eq!(p.candidates.len(), 1);
            assert_eq!(p.candidates[0].provider_id, "p2");
            assert_eq!(p.skipped.len(), 1);
            assert_eq!(p.skipped[0].provider_id, "p1");
        }

        // Expired cooldown re-enables p1 automatically!
        let expired_cd = vec![ProviderCooldownRecord {
            cooldown_until: Some(past),
            ..active_cd[0].clone()
        }];
        let plan2 = RouterService::plan_candidates(
            "open-auto",
            true,
            &candidates,
            Some(&policy),
            &expired_cd,
            &text_req(),
            now,
        );
        assert!(plan2.is_ok());
        if let Ok(p) = plan2 {
            assert_eq!(p.candidates.len(), 2);
            assert_eq!(p.candidates[0].provider_id, "p1");
        }
    }

    #[test]
    fn capability_filter_skips_non_vision_and_selects_vision_model() {
        let now = OffsetDateTime::now_utc();
        let candidates = vec![
            make_cand("p1", "text-only", CapabilitySupport::Unsupported),
            make_cand("p2", "vision-ok", CapabilitySupport::Supported),
        ];
        let mut req = text_req();
        req.messages[0].parts.push(ContentPart::Image {
            data_or_url: "data:image/png;base64,AA==".to_owned(),
            media_type: Some("image/png".to_owned()),
        });

        let plan =
            RouterService::plan_candidates("open-auto", true, &candidates, None, &[], &req, now);
        assert!(plan.is_ok());
        if let Ok(p) = plan {
            assert_eq!(p.candidates.len(), 1);
            assert_eq!(p.candidates[0].model_id, "vision-ok");
            assert_eq!(p.skipped.len(), 1);
        }
    }
}
