use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{StreamExt, stream};
use open_api::{
    ALIAS_OPEN_AUTO, ChatCompletionRequest, ModelObject, ModelsListResponse, OpenModelMetadata,
    from_canonical_chunk, from_canonical_response, generate_completion_id,
};
use open_auth::{ApiKeyPrincipal, AuthError, AuthService};
use open_conversation::{
    ConversationError, ConversationMessageView, ConversationService, CreateConversationInput,
    build_context_window,
};
use open_core::{ErrorKind, OpenError, RequestId};
use open_oauth::{OAuthError, ProviderConnectionService};
use open_provider::{
    CanonicalCompletionRequest, CanonicalMessage, ContentPart, MessageMeta, MessageRole,
    ModelCapabilities, ModelDescriptor, ProviderAdapter, ProviderError, ProviderStream, TokenUsage,
    UsageStatus,
};
use open_router::{
    IdempotencyLookup, RouteCandidate, RouterError, RouterService, RoutingDecision,
    SkippedCandidate,
};
use open_storage::{ConversationRecord, Database, ProviderModelRecord};
use open_usage::{
    AttemptOutcome, AttemptOutcomeRecord, GatewayExecutionRecord, RequestOutcomeStatus, UsageError,
    UsageService,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::{error, info, warn};

use crate::admin_api::auth_error_response;
use crate::http::AppState;

const IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// Mounts `/v1/*` gateway endpoints authenticated strictly via OPEN API Keys
/// (`Authorization: Bearer sk-open-...`), never via dashboard session cookies.
pub fn build_gateway_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/models", get(list_models_handler))
        .route("/v1/chat/completions", post(chat_completions_handler))
        .route(
            "/v1/conversations",
            get(list_conversations_handler).post(create_conversation_handler),
        )
        .route(
            "/v1/conversations/{conversation_id}",
            get(get_conversation_handler).delete(delete_conversation_handler),
        )
        .route(
            "/v1/conversations/{conversation_id}/messages",
            get(list_conversation_messages_handler),
        )
        .route("/v1/usage", get(usage_summary_handler))
        .route("/v1/usage/providers", get(usage_by_provider_handler))
        .route("/v1/usage/models", get(usage_by_model_handler))
        .route("/v1/usage/requests", get(usage_requests_handler))
}

#[derive(Debug, Deserialize)]
struct PaginationQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ConversationsListResponse {
    conversations: Vec<ConversationRecord>,
}

#[derive(Debug, Serialize)]
struct ConversationSingleResponse {
    conversation: ConversationRecord,
}

#[derive(Debug, Serialize)]
struct ConversationMessagesResponse {
    conversation_id: String,
    messages: Vec<ConversationMessageView>,
}

#[derive(Debug, Serialize)]
struct DeleteConversationResponse {
    deleted: bool,
    conversation_id: String,
}

struct ActiveModelEntry {
    provider_id: String,
    model: ProviderModelRecord,
    adapter: Arc<dyn ProviderAdapter>,
    capabilities: ModelCapabilities,
}

async fn list_models_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_api_key(&state, &headers, "models:read").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    let active_models = match load_active_workspace_models(&state, &principal.workspace_id).await {
        Ok(list) => list,
        Err(err) => {
            error!(
                request_id = %request_id,
                error = %err,
                "Failed to load workspace models for GET /v1/models"
            );
            let public = OpenError::new(ErrorKind::Database, "Failed to load available models")
                .with_code("storage_unavailable");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(public.to_envelope(&request_id)),
            )
                .into_response();
        }
    };

    let created = OffsetDateTime::now_utc().unix_timestamp();
    let mut data = Vec::with_capacity(active_models.len() + 1);

    if let Some(first) = active_models.first() {
        data.push(ModelObject {
            id: ALIAS_OPEN_AUTO.to_owned(),
            object: "model".to_owned(),
            created,
            owned_by: "open".to_owned(),
            open: OpenModelMetadata {
                provider_id: first.provider_id.clone(),
                model_id: first.model.model_id.clone(),
                display_name: "OPEN Auto Alias".to_owned(),
                is_alias: true,
                context_window: first.model.context_window,
                max_input_tokens: first.model.max_input_tokens,
                max_output_tokens: first.model.max_output_tokens,
                capabilities: first.capabilities.clone(),
                last_verified_at: first.model.last_verified_at.clone(),
            },
        });
    }

    for entry in active_models {
        data.push(ModelObject {
            id: format!("{}/{}", entry.provider_id, entry.model.model_id),
            object: "model".to_owned(),
            created,
            owned_by: entry.provider_id.clone(),
            open: OpenModelMetadata {
                provider_id: entry.provider_id,
                model_id: entry.model.model_id,
                display_name: entry.model.display_name,
                is_alias: false,
                context_window: entry.model.context_window,
                max_input_tokens: entry.model.max_input_tokens,
                max_output_tokens: entry.model.max_output_tokens,
                capabilities: entry.capabilities,
                last_verified_at: entry.model.last_verified_at,
            },
        });
    }

    (
        StatusCode::OK,
        Json(ModelsListResponse {
            object: "list".to_owned(),
            data,
        }),
    )
        .into_response()
}

#[allow(clippy::too_many_lines)]
async fn chat_completions_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match require_api_key(&state, &headers, "gateway:chat").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    let started = Instant::now();

    let payload: ChatCompletionRequest = match serde_json::from_slice(&body) {
        Ok(req) => req,
        Err(_) => {
            let err = OpenError::new(
                ErrorKind::Validation,
                "Invalid JSON payload for /v1/chat/completions",
            )
            .with_code("invalid_json");
            return (StatusCode::BAD_REQUEST, Json(err.to_envelope(&request_id))).into_response();
        }
    };

    let requested_model = payload.model.trim().to_owned();
    let is_stream = payload.stream;

    // 1. Check Idempotency-Key (non-streaming requests only, PRD Section 8.3).
    let idempotency_key = headers
        .get(IDEMPOTENCY_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .map(str::to_owned);

    if !is_stream && let Some(ref idem_key) = idempotency_key {
        match RouterService::lookup_idempotency(
            &state.db,
            &principal.workspace_id,
            &principal.project_id,
            idem_key,
            &body,
        )
        .await
        {
            Ok(IdempotencyLookup::Replay {
                status_code,
                response_body_json,
            }) => {
                let st = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
                let mut resp = (
                    st,
                    [(header::CONTENT_TYPE, "application/json")],
                    response_body_json,
                )
                    .into_response();
                resp.headers_mut().insert(
                    HeaderName::from_static("x-idempotency-replayed"),
                    HeaderValue::from_static("true"),
                );
                return resp;
            }
            Ok(IdempotencyLookup::Miss) => {}
            Err(RouterError::IdempotencyConflict) => {
                let err = OpenError::new(
                    ErrorKind::Validation,
                    "Idempotency-Key was already used with a different request payload",
                )
                .with_code("idempotency_key_conflict");
                return (StatusCode::CONFLICT, Json(err.to_envelope(&request_id))).into_response();
            }
            Err(err) => {
                warn!(request_id = %request_id, error = %err, "Idempotency lookup failed");
            }
        }
    }

    // 2. Validate incoming OpenAI request into canonical messages first.
    let incoming_canonical = match payload.validate_and_to_canonical(&requested_model) {
        Ok(req) => req,
        Err(open_err) => {
            let status = status_from_kind(open_err.kind);
            record_failed_request(
                &state.db,
                &principal,
                &request_id,
                None,
                &requested_model,
                None,
                None,
                is_stream,
                status.as_u16(),
                &open_err.code,
                elapsed_ms(started),
                Vec::new(),
            )
            .await;
            return (status, Json(open_err.to_envelope(&request_id))).into_response();
        }
    };

    // 3. Conversation handling: stateless vs stateful (PRD Section 9.1).
    let ext = payload.open.clone().unwrap_or_default();
    let (active_conversation, prior_history) = if let Some(ref conv_id) = ext.conversation_id {
        if !principal.has_scope("conversations:rw") {
            return auth_error_response(
                AuthError::Forbidden("API key is missing required scope 'conversations:rw'".into()),
                &request_id,
            );
        }
        match ConversationService::load_canonical_history(
            &state.db,
            &principal.workspace_id,
            &principal.project_id,
            conv_id,
        )
        .await
        {
            Ok((conv, history)) => (Some(conv), history),
            Err(err) => return conversation_error_response(err, &request_id),
        }
    } else if ext.create_conversation {
        if !principal.has_scope("conversations:rw") {
            return auth_error_response(
                AuthError::Forbidden("API key is missing required scope 'conversations:rw'".into()),
                &request_id,
            );
        }
        let derived_title = derive_conversation_title(&incoming_canonical.messages);
        match ConversationService::create(
            &state.db,
            &principal.workspace_id,
            &principal.project_id,
            None,
            Some(&principal.key_id),
            CreateConversationInput {
                title: Some(derived_title),
                system_prompt: None,
                default_provider_id: None,
                default_model_id: None,
            },
        )
        .await
        {
            Ok(conv) => (Some(conv), Vec::new()),
            Err(err) => return conversation_error_response(err, &request_id),
        }
    } else {
        (None, Vec::new())
    };

    let conv_id_opt = active_conversation.as_ref().map(|c| c.id.clone());

    // 4. Load connected workspace models, active routing policy, and provider cooldowns.
    let active_models = match load_active_workspace_models(&state, &principal.workspace_id).await {
        Ok(list) => list,
        Err(err) => {
            error!(
                request_id = %request_id,
                error = %err,
                "Storage failure while resolving gateway models"
            );
            let public = OpenError::new(ErrorKind::Database, "Storage is temporarily unavailable")
                .with_code("storage_unavailable");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(public.to_envelope(&request_id)),
            )
                .into_response();
        }
    };

    let adapter_map: HashMap<(String, String), Arc<dyn ProviderAdapter>> = active_models
        .iter()
        .map(|e| {
            (
                (e.provider_id.clone(), e.model.model_id.clone()),
                Arc::clone(&e.adapter),
            )
        })
        .collect();

    let route_candidates: Vec<RouteCandidate> = active_models
        .iter()
        .map(|e| RouteCandidate {
            provider_id: e.provider_id.clone(),
            model_id: e.model.model_id.clone(),
            descriptor: model_record_to_descriptor(&e.model, e.capabilities.clone()),
        })
        .collect();

    let policy =
        RouterService::get_active_policy(&state.db, &principal.workspace_id, &principal.project_id)
            .await
            .ok()
            .flatten();
    let cooldowns = state
        .db
        .list_provider_cooldowns_in_workspace(&principal.workspace_id)
        .await
        .unwrap_or_default();

    let is_auto_alias = requested_model == ALIAS_OPEN_AUTO;

    let plan = match RouterService::plan_candidates(
        &requested_model,
        is_auto_alias,
        &route_candidates,
        policy.as_ref(),
        &cooldowns,
        &incoming_canonical,
        OffsetDateTime::now_utc(),
    ) {
        Ok(p) => p,
        Err(prov_err) => {
            let (status, open_err) = map_provider_error(&prov_err);
            let dur = elapsed_ms(started);
            record_failed_request(
                &state.db,
                &principal,
                &request_id,
                conv_id_opt.clone(),
                &requested_model,
                None,
                None,
                is_stream,
                status.as_u16(),
                &open_err.code,
                dur,
                Vec::new(),
            )
            .await;
            return (status, Json(open_err.to_envelope(&request_id))).into_response();
        }
    };

    let Some(keyring) = state.current_keyring() else {
        let open_err = OpenError::new(
            ErrorKind::Configuration,
            "Master encryption key is not configured on this server",
        )
        .with_code("master_key_unavailable");
        record_failed_request(
            &state.db,
            &principal,
            &request_id,
            conv_id_opt,
            &requested_model,
            None,
            None,
            is_stream,
            StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
            &open_err.code,
            elapsed_ms(started),
            Vec::new(),
        )
        .await;
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(open_err.to_envelope(&request_id)),
        )
            .into_response();
    };

    // 5. Execute across planned candidates with bounded retry, cooldown updates, and
    //    strict PRD Section 8.2/8.3 fallback rules.
    let mut attempts: Vec<AttemptOutcomeRecord> = Vec::new();
    let mut runtime_skipped: Vec<SkippedCandidate> = Vec::new();
    let mut attempt_counter: u32 = 0;
    let mut last_error: Option<(StatusCode, OpenError, String, String)> = None;

    for (cand_idx, cand) in plan.candidates.iter().enumerate() {
        let Some(adapter) = adapter_map.get(&(cand.provider_id.clone(), cand.model_id.clone()))
        else {
            continue;
        };

        // Build per-candidate context window (stateful conversations trim deterministically).
        let effective_messages = if let Some(ref conv) = active_conversation {
            let max_in = cand
                .descriptor
                .max_input_tokens
                .or(cand.descriptor.context_window);
            match build_context_window(
                conv.system_prompt.as_deref(),
                &prior_history,
                &incoming_canonical.messages,
                max_in,
            ) {
                Ok(ctx) => ctx.messages,
                Err(conv_err) => {
                    return conversation_error_response(conv_err, &request_id);
                }
            }
        } else {
            incoming_canonical.messages.clone()
        };

        let candidate_req = CanonicalCompletionRequest {
            model_id: cand.model_id.clone(),
            messages: effective_messages,
            ..incoming_canonical.clone()
        };

        let credential = match ProviderConnectionService::decrypt_connection_credential(
            &state.db,
            &keyring,
            &principal.workspace_id,
            &cand.provider_id,
        )
        .await
        {
            Ok(cred) => cred,
            Err(oauth_err) => {
                let (status, open_err) = map_oauth_error(&oauth_err);
                last_error = Some((
                    status,
                    open_err,
                    cand.provider_id.clone(),
                    cand.model_id.clone(),
                ));
                continue;
            }
        };

        let max_tries_for_cand = plan.max_retries.saturating_add(1);
        for try_idx in 0..max_tries_for_cand {
            attempt_counter = attempt_counter.saturating_add(1);
            let attempt_started = Instant::now();

            if !is_stream {
                match adapter.complete(&credential, &candidate_req).await {
                    Ok(canonical_resp) => {
                        let attempt_ms = elapsed_ms(attempt_started);
                        let total_ms = elapsed_ms(started);
                        attempts.push(AttemptOutcomeRecord {
                            attempt_number: attempt_counter,
                            provider_id: cand.provider_id.clone(),
                            model_id: cand.model_id.clone(),
                            outcome: AttemptOutcome::Succeeded,
                            error_code: None,
                            duration_ms: attempt_ms,
                        });

                        let _ = RouterService::record_success(
                            &state.db,
                            &principal.workspace_id,
                            &cand.provider_id,
                            &cand.model_id,
                            attempt_ms,
                        )
                        .await;

                        let decision = RouterService::build_decision(
                            &plan,
                            &cand.provider_id,
                            &cand.model_id,
                            attempt_counter,
                            cand_idx > 0,
                            runtime_skipped,
                        );

                        let exec = GatewayExecutionRecord {
                            request_id: request_id.as_str().to_owned(),
                            workspace_id: principal.workspace_id.clone(),
                            project_id: principal.project_id.clone(),
                            api_key_id: Some(principal.key_id.clone()),
                            conversation_id: conv_id_opt.clone(),
                            requested_model: requested_model.clone(),
                            resolved_provider_id: Some(cand.provider_id.clone()),
                            resolved_model_id: Some(cand.model_id.clone()),
                            stream: false,
                            status: RequestOutcomeStatus::Succeeded,
                            error_code: None,
                            http_status: StatusCode::OK.as_u16(),
                            duration_ms: total_ms,
                            attempts,
                            usage: Some(canonical_resp.usage.clone()),
                        };

                        let req_rec_id =
                            UsageService::record_execution(&state.db, &exec).await.ok();

                        // Persist conversation turn atomically when stateful (PRD Section 9.1 & 9.4).
                        if let Some(ref cid) = conv_id_opt
                            && let Err(err) = ConversationService::persist_turn(
                                &state.db,
                                &principal.workspace_id,
                                &principal.project_id,
                                cid,
                                &incoming_canonical.messages,
                                &canonical_resp.message,
                                &cand.provider_id,
                                &cand.model_id,
                                &canonical_resp.usage,
                                req_rec_id.as_deref(),
                            )
                            .await
                        {
                            warn!(
                                request_id = %request_id,
                                error = %err,
                                "Failed to persist conversation messages"
                            );
                        }

                        info!(
                            request_id = %request_id,
                            workspace_id = %principal.workspace_id,
                            project_id = %principal.project_id,
                            provider_id = %cand.provider_id,
                            model_id = %cand.model_id,
                            attempts = decision.attempts,
                            fallback_used = decision.fallback_used,
                            duration_ms = total_ms,
                            "Gateway completion succeeded"
                        );

                        let mut dto = from_canonical_response(
                            generate_completion_id(),
                            &canonical_resp,
                            &request_id,
                        );
                        dto.open.conversation_id = conv_id_opt;
                        dto.open.routing_explanation = Some(decision.explanation);
                        dto.open.fallback_used = Some(decision.fallback_used);

                        if let Some(ref idem_key) = idempotency_key
                            && let Ok(serialized) = serde_json::to_string(&dto)
                        {
                            let _ = RouterService::store_idempotency(
                                &state.db,
                                &principal.workspace_id,
                                &principal.project_id,
                                idem_key,
                                &body,
                                StatusCode::OK.as_u16(),
                                &serialized,
                            )
                            .await;
                        }

                        return (StatusCode::OK, Json(dto)).into_response();
                    }
                    Err(prov_err) => {
                        let attempt_ms = elapsed_ms(attempt_started);
                        let (status, open_err) = map_provider_error(&prov_err);
                        attempts.push(AttemptOutcomeRecord {
                            attempt_number: attempt_counter,
                            provider_id: cand.provider_id.clone(),
                            model_id: cand.model_id.clone(),
                            outcome: AttemptOutcome::Failed,
                            error_code: Some(prov_err.code().to_owned()),
                            duration_ms: attempt_ms,
                        });

                        let _ = RouterService::record_failure(
                            &state.db,
                            &principal.workspace_id,
                            &cand.provider_id,
                            &cand.model_id,
                            &prov_err,
                            plan.cooldown_secs,
                        )
                        .await;

                        // PRD Section 8.2: NEVER retry or fallback on non-eligible errors
                        // (SafetyRefusal, Authentication, InvalidRequest, CapabilityUnsupported, ContextLength).
                        if !prov_err.is_fallback_eligible() {
                            record_failed_request(
                                &state.db,
                                &principal,
                                &request_id,
                                conv_id_opt,
                                &requested_model,
                                Some(cand.provider_id.clone()),
                                Some(cand.model_id.clone()),
                                false,
                                status.as_u16(),
                                &open_err.code,
                                elapsed_ms(started),
                                attempts,
                            )
                            .await;
                            return (status, Json(open_err.to_envelope(&request_id)))
                                .into_response();
                        }

                        last_error = Some((
                            status,
                            open_err,
                            cand.provider_id.clone(),
                            cand.model_id.clone(),
                        ));

                        if try_idx + 1 < max_tries_for_cand {
                            let delay =
                                RouterService::backoff_delay(try_idx, u64::from(attempt_counter));
                            tokio::time::sleep(delay).await;
                        } else {
                            runtime_skipped.push(SkippedCandidate {
                                provider_id: cand.provider_id.clone(),
                                model_id: cand.model_id.clone(),
                                reason: format!("failed with {}", prov_err.code()),
                            });
                        }
                    }
                }
            } else {
                // Streaming: pre-first-byte errors MAY retry/fallback if eligible (PRD Section 8.3).
                match adapter.stream(&credential, &candidate_req).await {
                    Ok(provider_stream) => {
                        let decision = RouterService::build_decision(
                            &plan,
                            &cand.provider_id,
                            &cand.model_id,
                            attempt_counter,
                            cand_idx > 0,
                            runtime_skipped,
                        );

                        return build_sse_response(
                            state.db.clone(),
                            provider_stream,
                            principal,
                            request_id,
                            conv_id_opt,
                            incoming_canonical.messages,
                            requested_model,
                            cand.provider_id.clone(),
                            cand.model_id.clone(),
                            decision,
                            attempts,
                            attempt_counter,
                            started,
                            attempt_started,
                        );
                    }
                    Err(prov_err) => {
                        let attempt_ms = elapsed_ms(attempt_started);
                        let (status, open_err) = map_provider_error(&prov_err);
                        attempts.push(AttemptOutcomeRecord {
                            attempt_number: attempt_counter,
                            provider_id: cand.provider_id.clone(),
                            model_id: cand.model_id.clone(),
                            outcome: AttemptOutcome::Failed,
                            error_code: Some(prov_err.code().to_owned()),
                            duration_ms: attempt_ms,
                        });

                        let _ = RouterService::record_failure(
                            &state.db,
                            &principal.workspace_id,
                            &cand.provider_id,
                            &cand.model_id,
                            &prov_err,
                            plan.cooldown_secs,
                        )
                        .await;

                        if !prov_err.is_fallback_eligible() {
                            record_failed_request(
                                &state.db,
                                &principal,
                                &request_id,
                                conv_id_opt,
                                &requested_model,
                                Some(cand.provider_id.clone()),
                                Some(cand.model_id.clone()),
                                true,
                                status.as_u16(),
                                &open_err.code,
                                elapsed_ms(started),
                                attempts,
                            )
                            .await;
                            return (status, Json(open_err.to_envelope(&request_id)))
                                .into_response();
                        }

                        last_error = Some((
                            status,
                            open_err,
                            cand.provider_id.clone(),
                            cand.model_id.clone(),
                        ));

                        if try_idx + 1 < max_tries_for_cand {
                            let delay =
                                RouterService::backoff_delay(try_idx, u64::from(attempt_counter));
                            tokio::time::sleep(delay).await;
                        } else {
                            runtime_skipped.push(SkippedCandidate {
                                provider_id: cand.provider_id.clone(),
                                model_id: cand.model_id.clone(),
                                reason: format!("failed with {}", prov_err.code()),
                            });
                        }
                    }
                }
            }
        }
    }

    // All candidates exhausted.
    let (status, open_err, last_prov, last_model) = last_error.unwrap_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            OpenError::new(
                ErrorKind::ProviderUnavailable,
                "All provider candidates failed to serve this request",
            )
            .with_code("all_providers_failed"),
            String::new(),
            String::new(),
        )
    });

    record_failed_request(
        &state.db,
        &principal,
        &request_id,
        conv_id_opt,
        &requested_model,
        (!last_prov.is_empty()).then_some(last_prov),
        (!last_model.is_empty()).then_some(last_model),
        is_stream,
        status.as_u16(),
        &open_err.code,
        elapsed_ms(started),
        attempts,
    )
    .await;

    (status, Json(open_err.to_envelope(&request_id))).into_response()
}

#[allow(clippy::too_many_arguments)]
fn build_sse_response(
    db: Database,
    provider_stream: ProviderStream,
    principal: ApiKeyPrincipal,
    request_id: RequestId,
    conversation_id: Option<String>,
    incoming_messages: Vec<CanonicalMessage>,
    requested_model: String,
    provider_id: String,
    model_id: String,
    decision: RoutingDecision,
    prior_attempts: Vec<AttemptOutcomeRecord>,
    attempt_number: u32,
    started: Instant,
    attempt_started: Instant,
) -> Response {
    let sse_state = StreamState {
        inner: provider_stream,
        db,
        principal,
        request_id,
        conversation_id,
        incoming_messages,
        requested_model,
        provider_id,
        model_id,
        decision,
        prior_attempts,
        attempt_number,
        completion_id: generate_completion_id(),
        created: OffsetDateTime::now_utc().unix_timestamp(),
        started,
        attempt_started,
        sent_first_chunk: false,
        accumulated_text: String::new(),
        last_usage: None,
        done: false,
        finalized: false,
    };

    let event_stream = stream::unfold(sse_state, |mut st| async move {
        if st.done {
            return None;
        }

        match st.inner.next().await {
            Some(Ok(chunk)) => {
                if let Some(ref delta) = chunk.delta_text
                    && st.accumulated_text.len() < 1_048_576
                {
                    st.accumulated_text.push_str(delta);
                }
                if let Some(u) = chunk.usage.clone() {
                    st.last_usage = Some(u);
                }
                let include_role = !st.sent_first_chunk;
                st.sent_first_chunk = true;

                let mut dto = from_canonical_chunk(
                    &st.completion_id,
                    st.created,
                    &st.provider_id,
                    &st.model_id,
                    include_role,
                    &chunk,
                    &st.request_id,
                );
                dto.open.conversation_id = st.conversation_id.clone();
                if include_role {
                    dto.open.routing_explanation = Some(st.decision.explanation.clone());
                    dto.open.fallback_used = Some(st.decision.fallback_used);
                }
                let data = serde_json::to_string(&dto).unwrap_or_else(|_| "{}".to_owned());
                Some((Ok::<Event, Infallible>(Event::default().data(data)), st))
            }
            Some(Err(prov_err)) => {
                // Mid-stream failure: NEVER restart on another provider and NEVER emit [DONE]
                // (PRD Section 8.3). Emit structured SSE `error` event and persist failure.
                st.done = true;
                st.finalized = true;

                let (_, open_err) = map_provider_error(&prov_err);
                let total_ms = elapsed_ms(st.started);
                let attempt_ms = elapsed_ms(st.attempt_started);

                let mut all_attempts = st.prior_attempts.clone();
                all_attempts.push(AttemptOutcomeRecord {
                    attempt_number: st.attempt_number,
                    provider_id: st.provider_id.clone(),
                    model_id: st.model_id.clone(),
                    outcome: AttemptOutcome::StreamInterrupted,
                    error_code: Some(prov_err.code().to_owned()),
                    duration_ms: attempt_ms,
                });

                let exec = GatewayExecutionRecord {
                    request_id: st.request_id.as_str().to_owned(),
                    workspace_id: st.principal.workspace_id.clone(),
                    project_id: st.principal.project_id.clone(),
                    api_key_id: Some(st.principal.key_id.clone()),
                    conversation_id: st.conversation_id.clone(),
                    requested_model: st.requested_model.clone(),
                    resolved_provider_id: Some(st.provider_id.clone()),
                    resolved_model_id: Some(st.model_id.clone()),
                    stream: true,
                    status: RequestOutcomeStatus::Failed,
                    error_code: Some(open_err.code.clone()),
                    http_status: StatusCode::OK.as_u16(),
                    duration_ms: total_ms,
                    attempts: all_attempts,
                    usage: st.last_usage.clone(),
                };

                if let Err(err) = UsageService::record_execution(&st.db, &exec).await {
                    warn!(
                        request_id = %st.request_id,
                        error = %err,
                        "Failed to persist interrupted stream record"
                    );
                }

                let err_json = serde_json::to_string(&open_err.to_envelope(&st.request_id))
                    .unwrap_or_else(|_| "{}".to_owned());
                Some((
                    Ok::<Event, Infallible>(Event::default().event("error").data(err_json)),
                    st,
                ))
            }
            None => {
                // Clean stream completion: persist Succeeded + usage + stateful conversation
                // turn BEFORE yielding [DONE].
                st.done = true;
                st.finalized = true;

                let total_ms = elapsed_ms(st.started);
                let attempt_ms = elapsed_ms(st.attempt_started);
                let final_usage = st.last_usage.clone().unwrap_or(TokenUsage {
                    prompt_tokens: None,
                    completion_tokens: None,
                    total_tokens: None,
                    status: UsageStatus::Unknown,
                });

                let _ = RouterService::record_success(
                    &st.db,
                    &st.principal.workspace_id,
                    &st.provider_id,
                    &st.model_id,
                    attempt_ms,
                )
                .await;

                let mut all_attempts = st.prior_attempts.clone();
                all_attempts.push(AttemptOutcomeRecord {
                    attempt_number: st.attempt_number,
                    provider_id: st.provider_id.clone(),
                    model_id: st.model_id.clone(),
                    outcome: AttemptOutcome::Succeeded,
                    error_code: None,
                    duration_ms: attempt_ms,
                });

                let exec = GatewayExecutionRecord {
                    request_id: st.request_id.as_str().to_owned(),
                    workspace_id: st.principal.workspace_id.clone(),
                    project_id: st.principal.project_id.clone(),
                    api_key_id: Some(st.principal.key_id.clone()),
                    conversation_id: st.conversation_id.clone(),
                    requested_model: st.requested_model.clone(),
                    resolved_provider_id: Some(st.provider_id.clone()),
                    resolved_model_id: Some(st.model_id.clone()),
                    stream: true,
                    status: RequestOutcomeStatus::Succeeded,
                    error_code: None,
                    http_status: StatusCode::OK.as_u16(),
                    duration_ms: total_ms,
                    attempts: all_attempts,
                    usage: Some(final_usage.clone()),
                };

                let req_rec_id = UsageService::record_execution(&st.db, &exec).await.ok();

                if let Some(ref cid) = st.conversation_id {
                    let assistant_msg = CanonicalMessage {
                        role: MessageRole::Assistant,
                        parts: vec![ContentPart::Text {
                            text: st.accumulated_text.clone(),
                        }],
                        meta: MessageMeta {
                            provider_id: Some(st.provider_id.clone()),
                            model_id: Some(st.model_id.clone()),
                            usage_status: final_usage.status,
                        },
                    };
                    let _ = ConversationService::persist_turn(
                        &st.db,
                        &st.principal.workspace_id,
                        &st.principal.project_id,
                        cid,
                        &st.incoming_messages,
                        &assistant_msg,
                        &st.provider_id,
                        &st.model_id,
                        &final_usage,
                        req_rec_id.as_deref(),
                    )
                    .await;
                }

                Some((Ok::<Event, Infallible>(Event::default().data("[DONE]")), st))
            }
        }
    });

    Sse::new(event_stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response()
}

struct StreamState {
    inner: ProviderStream,
    db: Database,
    principal: ApiKeyPrincipal,
    request_id: RequestId,
    conversation_id: Option<String>,
    incoming_messages: Vec<CanonicalMessage>,
    requested_model: String,
    provider_id: String,
    model_id: String,
    decision: RoutingDecision,
    prior_attempts: Vec<AttemptOutcomeRecord>,
    attempt_number: u32,
    completion_id: String,
    created: i64,
    started: Instant,
    attempt_started: Instant,
    sent_first_chunk: bool,
    accumulated_text: String,
    last_usage: Option<TokenUsage>,
    done: bool,
    finalized: bool,
}

impl Drop for StreamState {
    fn drop(&mut self) {
        if self.finalized {
            return;
        }
        let db = self.db.clone();
        let mut all_attempts = self.prior_attempts.clone();
        all_attempts.push(AttemptOutcomeRecord {
            attempt_number: self.attempt_number,
            provider_id: self.provider_id.clone(),
            model_id: self.model_id.clone(),
            outcome: AttemptOutcome::StreamInterrupted,
            error_code: Some("client_cancelled".to_owned()),
            duration_ms: elapsed_ms(self.attempt_started),
        });
        let exec = GatewayExecutionRecord {
            request_id: self.request_id.as_str().to_owned(),
            workspace_id: self.principal.workspace_id.clone(),
            project_id: self.principal.project_id.clone(),
            api_key_id: Some(self.principal.key_id.clone()),
            conversation_id: self.conversation_id.clone(),
            requested_model: self.requested_model.clone(),
            resolved_provider_id: Some(self.provider_id.clone()),
            resolved_model_id: Some(self.model_id.clone()),
            stream: true,
            status: RequestOutcomeStatus::Cancelled,
            error_code: Some("client_cancelled".to_owned()),
            http_status: StatusCode::OK.as_u16(),
            duration_ms: elapsed_ms(self.started),
            attempts: all_attempts,
            usage: self.last_usage.clone(),
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = UsageService::record_execution(&db, &exec).await;
            });
        }
    }
}

// --- Conversation CRUD endpoints (/v1/conversations*) ---

async fn list_conversations_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Query(query): Query<PaginationQuery>,
) -> Response {
    let principal = match require_api_key(&state, &headers, "conversations:rw").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    match ConversationService::list(
        &state.db,
        &principal.workspace_id,
        &principal.project_id,
        query.limit.unwrap_or(50),
        query.offset.unwrap_or(0),
    )
    .await
    {
        Ok(conversations) => (
            StatusCode::OK,
            Json(ConversationsListResponse { conversations }),
        )
            .into_response(),
        Err(err) => conversation_error_response(err, &request_id),
    }
}

async fn create_conversation_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let principal = match require_api_key(&state, &headers, "conversations:rw").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    let input: CreateConversationInput = if body.is_empty() {
        CreateConversationInput {
            title: None,
            system_prompt: None,
            default_provider_id: None,
            default_model_id: None,
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(_) => {
                let err = OpenError::new(
                    ErrorKind::Validation,
                    "Invalid JSON body for POST /v1/conversations",
                )
                .with_code("invalid_json");
                return (StatusCode::BAD_REQUEST, Json(err.to_envelope(&request_id)))
                    .into_response();
            }
        }
    };

    match ConversationService::create(
        &state.db,
        &principal.workspace_id,
        &principal.project_id,
        None,
        Some(&principal.key_id),
        input,
    )
    .await
    {
        Ok(conversation) => (
            StatusCode::CREATED,
            Json(ConversationSingleResponse { conversation }),
        )
            .into_response(),
        Err(err) => conversation_error_response(err, &request_id),
    }
}

async fn get_conversation_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
) -> Response {
    let principal = match require_api_key(&state, &headers, "conversations:rw").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    match ConversationService::get(
        &state.db,
        &principal.workspace_id,
        &principal.project_id,
        &conversation_id,
    )
    .await
    {
        Ok(conversation) => (
            StatusCode::OK,
            Json(ConversationSingleResponse { conversation }),
        )
            .into_response(),
        Err(err) => conversation_error_response(err, &request_id),
    }
}

async fn delete_conversation_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
) -> Response {
    let principal = match require_api_key(&state, &headers, "conversations:rw").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    match ConversationService::delete(
        &state.db,
        &principal.workspace_id,
        &principal.project_id,
        &conversation_id,
    )
    .await
    {
        Ok(()) => (
            StatusCode::OK,
            Json(DeleteConversationResponse {
                deleted: true,
                conversation_id,
            }),
        )
            .into_response(),
        Err(err) => conversation_error_response(err, &request_id),
    }
}

async fn list_conversation_messages_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
    Query(query): Query<PaginationQuery>,
) -> Response {
    let principal = match require_api_key(&state, &headers, "conversations:rw").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    match ConversationService::list_messages(
        &state.db,
        &principal.workspace_id,
        &principal.project_id,
        &conversation_id,
        query.limit.unwrap_or(100),
        query.offset.unwrap_or(0),
    )
    .await
    {
        Ok(messages) => (
            StatusCode::OK,
            Json(ConversationMessagesResponse {
                conversation_id,
                messages,
            }),
        )
            .into_response(),
        Err(err) => conversation_error_response(err, &request_id),
    }
}

// --- Usage endpoints (/v1/usage*) ---

async fn usage_summary_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_api_key(&state, &headers, "usage:read").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    match UsageService::get_summary(&state.db, &principal.workspace_id, &principal.project_id).await
    {
        Ok(summary) => (StatusCode::OK, Json(summary)).into_response(),
        Err(err) => usage_error_response(err, &request_id),
    }
}

async fn usage_by_provider_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_api_key(&state, &headers, "usage:read").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    match UsageService::get_by_provider(&state.db, &principal.workspace_id, &principal.project_id)
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => usage_error_response(err, &request_id),
    }
}

async fn usage_by_model_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_api_key(&state, &headers, "usage:read").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    match UsageService::get_by_model(&state.db, &principal.workspace_id, &principal.project_id)
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => usage_error_response(err, &request_id),
    }
}

async fn usage_requests_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Query(query): Query<PaginationQuery>,
) -> Response {
    let principal = match require_api_key(&state, &headers, "usage:read").await {
        Ok(p) => p,
        Err(resp) => return resp(&request_id),
    };

    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);

    match UsageService::list_requests(
        &state.db,
        &principal.workspace_id,
        &principal.project_id,
        limit,
        offset,
    )
    .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => usage_error_response(err, &request_id),
    }
}

async fn require_api_key(
    state: &AppState,
    headers: &HeaderMap,
    required_scope: &'static str,
) -> Result<ApiKeyPrincipal, Box<dyn FnOnce(&RequestId) -> Response + Send>> {
    let raw_bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    let Some(token) = raw_bearer else {
        return Err(Box::new(|request_id| {
            let err = OpenError::new(
                ErrorKind::Authentication,
                "Missing or malformed Authorization Bearer API key",
            )
            .with_code("missing_api_key");
            (StatusCode::UNAUTHORIZED, Json(err.to_envelope(request_id))).into_response()
        }));
    };

    let principal = match AuthService::authenticate_api_key(&state.db, token).await {
        Ok(p) => p,
        Err(err) => return Err(Box::new(move |req_id| auth_error_response(err, req_id))),
    };

    if !principal.has_scope(required_scope) {
        return Err(Box::new(move |req_id| {
            auth_error_response(
                AuthError::Forbidden(format!(
                    "API key is missing required scope '{required_scope}'"
                )),
                req_id,
            )
        }));
    }

    Ok(principal)
}

async fn load_active_workspace_models(
    state: &AppState,
    workspace_id: &str,
) -> Result<Vec<ActiveModelEntry>, open_storage::StorageError> {
    let connections = state
        .db
        .list_provider_connections_in_workspace(workspace_id)
        .await?;

    let connected_providers: HashSet<String> = connections
        .into_iter()
        .filter(|c| c.status == "connected")
        .map(|c| c.provider_id)
        .collect();

    if connected_providers.is_empty() {
        return Ok(Vec::new());
    }

    let models = state
        .db
        .list_provider_models_in_workspace(workspace_id, None)
        .await?;

    let mut entries = Vec::new();
    for m in models {
        if !m.is_enabled || !m.is_available || !connected_providers.contains(&m.provider_id) {
            continue;
        }
        let Ok(adapter) = state.registry.resolve_connectable_adapter(&m.provider_id) else {
            continue;
        };
        let capabilities =
            serde_json::from_str::<ModelCapabilities>(&m.capabilities_json).unwrap_or_default();
        entries.push(ActiveModelEntry {
            provider_id: m.provider_id.clone(),
            model: m,
            adapter,
            capabilities,
        });
    }

    Ok(entries)
}

fn model_record_to_descriptor(
    rec: &ProviderModelRecord,
    capabilities: ModelCapabilities,
) -> ModelDescriptor {
    ModelDescriptor {
        provider_id: rec.provider_id.clone(),
        model_id: rec.model_id.clone(),
        display_name: rec.display_name.clone(),
        context_window: rec.context_window.and_then(|v| u32::try_from(v).ok()),
        max_input_tokens: rec.max_input_tokens.and_then(|v| u32::try_from(v).ok()),
        max_output_tokens: rec.max_output_tokens.and_then(|v| u32::try_from(v).ok()),
        capabilities,
        available: rec.is_available,
        last_verified_at: rec.last_verified_at.clone(),
    }
}

fn derive_conversation_title(messages: &[CanonicalMessage]) -> String {
    for msg in messages {
        if msg.role == MessageRole::User {
            for part in &msg.parts {
                if let ContentPart::Text { text } = part {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        let short: String = trimmed.chars().take(60).collect();
                        return short;
                    }
                }
            }
        }
    }
    "New Conversation".to_owned()
}

fn map_provider_error(err: &ProviderError) -> (StatusCode, OpenError) {
    let kind = err.error_kind();
    let status = match err {
        ProviderError::NotFound(_) => StatusCode::NOT_FOUND,
        _ => status_from_kind(kind),
    };
    let open_err = OpenError::new(kind, err.to_string()).with_code(err.code());
    (status, open_err)
}

fn map_oauth_error(err: &OAuthError) -> (StatusCode, OpenError) {
    match err {
        OAuthError::Provider(prov) => map_provider_error(prov),
        OAuthError::ConnectionNotFound(provider_id) => (
            StatusCode::NOT_FOUND,
            OpenError::new(
                ErrorKind::Validation,
                format!("No active connection found for provider '{provider_id}'"),
            )
            .with_code("provider_not_connected"),
        ),
        OAuthError::ConnectionInactive(st) => (
            StatusCode::SERVICE_UNAVAILABLE,
            OpenError::new(
                ErrorKind::ProviderUnavailable,
                format!("Provider connection is not active (status: {st})"),
            )
            .with_code("provider_connection_inactive"),
        ),
        OAuthError::Security(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            OpenError::new(
                ErrorKind::Internal,
                "Failed to decrypt provider credentials",
            )
            .with_code("credential_decrypt_failed"),
        ),
        OAuthError::Storage(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            OpenError::new(ErrorKind::Database, "Storage is temporarily unavailable")
                .with_code("storage_unavailable"),
        ),
        _ => (
            StatusCode::BAD_GATEWAY,
            OpenError::new(ErrorKind::OAuth, "Provider authentication error")
                .with_code("oauth_failed"),
        ),
    }
}

fn conversation_error_response(err: ConversationError, request_id: &RequestId) -> Response {
    let (status, public) = match err {
        ConversationError::Validation(msg) => (
            StatusCode::BAD_REQUEST,
            OpenError::new(ErrorKind::Validation, msg).with_code("invalid_conversation"),
        ),
        ConversationError::NotFound(id) => (
            StatusCode::NOT_FOUND,
            OpenError::new(
                ErrorKind::Validation,
                format!("Conversation '{id}' was not found in this project"),
            )
            .with_code("conversation_not_found"),
        ),
        ConversationError::ContextLengthExceeded(msg) => (
            StatusCode::BAD_REQUEST,
            OpenError::new(ErrorKind::ContextLength, msg).with_code("context_length_exceeded"),
        ),
        ConversationError::Storage(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            OpenError::new(ErrorKind::Database, "Storage is temporarily unavailable")
                .with_code("storage_unavailable"),
        ),
    };
    (status, Json(public.to_envelope(request_id))).into_response()
}

fn usage_error_response(err: UsageError, request_id: &RequestId) -> Response {
    error!(request_id = %request_id, error = %err, "Usage query failed");
    let public = OpenError::new(ErrorKind::Database, "Failed to query usage statistics")
        .with_code("storage_unavailable");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(public.to_envelope(request_id)),
    )
        .into_response()
}

fn status_from_kind(kind: ErrorKind) -> StatusCode {
    StatusCode::from_u16(kind.http_status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[allow(clippy::too_many_arguments)]
async fn record_failed_request(
    db: &Database,
    principal: &ApiKeyPrincipal,
    request_id: &RequestId,
    conversation_id: Option<String>,
    requested_model: &str,
    resolved_provider_id: Option<String>,
    resolved_model_id: Option<String>,
    stream: bool,
    http_status: u16,
    error_code: &str,
    duration_ms: u64,
    attempts: Vec<AttemptOutcomeRecord>,
) {
    let exec = GatewayExecutionRecord {
        request_id: request_id.as_str().to_owned(),
        workspace_id: principal.workspace_id.clone(),
        project_id: principal.project_id.clone(),
        api_key_id: Some(principal.key_id.clone()),
        conversation_id,
        requested_model: requested_model.to_owned(),
        resolved_provider_id,
        resolved_model_id,
        stream,
        status: RequestOutcomeStatus::Failed,
        error_code: Some(error_code.to_owned()),
        http_status,
        duration_ms,
        attempts,
        usage: None,
    };

    if let Err(err) = UsageService::record_execution(db, &exec).await {
        warn!(
            request_id = %request_id,
            error = %err,
            "Failed to persist failed gateway request record"
        );
    }
}
