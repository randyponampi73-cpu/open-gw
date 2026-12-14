use std::collections::HashSet;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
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
use open_core::{ErrorKind, OpenError, RequestId};
use open_oauth::{OAuthError, ProviderConnectionService};
use open_provider::{
    ModelCapabilities, ModelDescriptor, ProviderAdapter, ProviderError, ProviderStream, TokenUsage,
    UsageStatus, validate_model_capabilities,
};
use open_storage::{Database, ProviderModelRecord};
use open_usage::{
    AttemptOutcome, AttemptOutcomeRecord, GatewayExecutionRecord, RequestOutcomeStatus, UsageError,
    UsageService,
};
use serde::Deserialize;
use time::OffsetDateTime;
use tracing::{error, info, warn};

use crate::admin_api::auth_error_response;
use crate::http::AppState;

/// Mounts `/v1/*` gateway endpoints authenticated strictly via OPEN API Keys
/// (`Authorization: Bearer sk-open-...`), never via dashboard session cookies.
pub fn build_gateway_routes() -> Router<AppState> {
    Router::new()
        .route("/v1/models", get(list_models_handler))
        .route("/v1/chat/completions", post(chat_completions_handler))
        .route("/v1/usage", get(usage_summary_handler))
        .route("/v1/usage/providers", get(usage_by_provider_handler))
        .route("/v1/usage/models", get(usage_by_model_handler))
        .route("/v1/usage/requests", get(usage_requests_handler))
}

#[derive(Debug, Deserialize)]
struct UsageRequestsQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

struct ResolvedModelTarget {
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

    for target in active_models {
        data.push(ModelObject {
            id: format!("{}/{}", target.provider_id, target.model.model_id),
            object: "model".to_owned(),
            created,
            owned_by: target.provider_id.clone(),
            open: OpenModelMetadata {
                provider_id: target.provider_id,
                model_id: target.model.model_id,
                display_name: target.model.display_name,
                is_alias: false,
                context_window: target.model.context_window,
                max_input_tokens: target.model.max_input_tokens,
                max_output_tokens: target.model.max_output_tokens,
                capabilities: target.capabilities,
                last_verified_at: target.model.last_verified_at,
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

    let target = match resolve_requested_model(&requested_model, active_models) {
        Ok(t) => t,
        Err((status, open_err)) => {
            record_failed_request(
                &state.db,
                &principal,
                &request_id,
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

    let canonical_req = match payload.validate_and_to_canonical(&target.model.model_id) {
        Ok(req) => req,
        Err(open_err) => {
            let status = status_from_kind(open_err.kind);
            record_failed_request(
                &state.db,
                &principal,
                &request_id,
                &requested_model,
                Some(target.provider_id.clone()),
                Some(target.model.model_id.clone()),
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

    let descriptor = model_record_to_descriptor(&target.model, target.capabilities.clone());
    if let Err(prov_err) = validate_model_capabilities(&descriptor, &canonical_req) {
        let (status, open_err) = map_provider_error(&prov_err);
        let dur = elapsed_ms(started);
        record_failed_request(
            &state.db,
            &principal,
            &request_id,
            &requested_model,
            Some(target.provider_id.clone()),
            Some(target.model.model_id.clone()),
            is_stream,
            status.as_u16(),
            &open_err.code,
            dur,
            vec![AttemptOutcomeRecord {
                attempt_number: 1,
                provider_id: target.provider_id.clone(),
                model_id: target.model.model_id.clone(),
                outcome: AttemptOutcome::Failed,
                error_code: Some(prov_err.code().to_owned()),
                duration_ms: dur,
            }],
        )
        .await;
        return (status, Json(open_err.to_envelope(&request_id))).into_response();
    }

    let Some(keyring) = state.keyring.as_ref() else {
        let open_err = OpenError::new(
            ErrorKind::Configuration,
            "Master encryption key is not configured on this server",
        )
        .with_code("master_key_unavailable");
        record_failed_request(
            &state.db,
            &principal,
            &request_id,
            &requested_model,
            Some(target.provider_id.clone()),
            Some(target.model.model_id.clone()),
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

    let credential = match ProviderConnectionService::decrypt_connection_credential(
        &state.db,
        keyring,
        &principal.workspace_id,
        &target.provider_id,
    )
    .await
    {
        Ok(cred) => cred,
        Err(oauth_err) => {
            let (status, open_err) = map_oauth_error(&oauth_err);
            record_failed_request(
                &state.db,
                &principal,
                &request_id,
                &requested_model,
                Some(target.provider_id.clone()),
                Some(target.model.model_id.clone()),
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

    let attempt_started = Instant::now();

    if !is_stream {
        match target.adapter.complete(&credential, &canonical_req).await {
            Ok(canonical_resp) => {
                let total_ms = elapsed_ms(started);
                let attempt_ms = elapsed_ms(attempt_started);
                let exec = GatewayExecutionRecord {
                    request_id: request_id.as_str().to_owned(),
                    workspace_id: principal.workspace_id.clone(),
                    project_id: principal.project_id.clone(),
                    api_key_id: Some(principal.key_id.clone()),
                    conversation_id: None,
                    requested_model: requested_model.clone(),
                    resolved_provider_id: Some(target.provider_id.clone()),
                    resolved_model_id: Some(target.model.model_id.clone()),
                    stream: false,
                    status: RequestOutcomeStatus::Succeeded,
                    error_code: None,
                    http_status: StatusCode::OK.as_u16(),
                    duration_ms: total_ms,
                    attempts: vec![AttemptOutcomeRecord {
                        attempt_number: 1,
                        provider_id: target.provider_id.clone(),
                        model_id: target.model.model_id.clone(),
                        outcome: AttemptOutcome::Succeeded,
                        error_code: None,
                        duration_ms: attempt_ms,
                    }],
                    usage: Some(canonical_resp.usage.clone()),
                };

                if let Err(err) = UsageService::record_execution(&state.db, &exec).await {
                    warn!(
                        request_id = %request_id,
                        error = %err,
                        "Failed to persist gateway usage execution record"
                    );
                }

                info!(
                    request_id = %request_id,
                    workspace_id = %principal.workspace_id,
                    project_id = %principal.project_id,
                    provider_id = %target.provider_id,
                    model_id = %target.model.model_id,
                    stream = false,
                    duration_ms = total_ms,
                    "Gateway completion succeeded"
                );

                let dto =
                    from_canonical_response(generate_completion_id(), &canonical_resp, &request_id);
                (StatusCode::OK, Json(dto)).into_response()
            }
            Err(prov_err) => {
                let (status, open_err) = map_provider_error(&prov_err);
                let total_ms = elapsed_ms(started);
                let attempt_ms = elapsed_ms(attempt_started);

                record_failed_request(
                    &state.db,
                    &principal,
                    &request_id,
                    &requested_model,
                    Some(target.provider_id.clone()),
                    Some(target.model.model_id.clone()),
                    false,
                    status.as_u16(),
                    &open_err.code,
                    total_ms,
                    vec![AttemptOutcomeRecord {
                        attempt_number: 1,
                        provider_id: target.provider_id.clone(),
                        model_id: target.model.model_id.clone(),
                        outcome: AttemptOutcome::Failed,
                        error_code: Some(prov_err.code().to_owned()),
                        duration_ms: attempt_ms,
                    }],
                )
                .await;

                warn!(
                    request_id = %request_id,
                    provider_id = %target.provider_id,
                    model_id = %target.model.model_id,
                    error_code = %open_err.code,
                    http_status = status.as_u16(),
                    "Gateway completion failed"
                );

                (status, Json(open_err.to_envelope(&request_id))).into_response()
            }
        }
    } else {
        // Open provider stream BEFORE returning HTTP 200 SSE headers so pre-first-byte errors
        // still map cleanly to HTTP 4xx/5xx ErrorEnvelope (PRD Section 8.3).
        let provider_stream = match target.adapter.stream(&credential, &canonical_req).await {
            Ok(s) => s,
            Err(prov_err) => {
                let (status, open_err) = map_provider_error(&prov_err);
                let total_ms = elapsed_ms(started);
                let attempt_ms = elapsed_ms(attempt_started);

                record_failed_request(
                    &state.db,
                    &principal,
                    &request_id,
                    &requested_model,
                    Some(target.provider_id.clone()),
                    Some(target.model.model_id.clone()),
                    true,
                    status.as_u16(),
                    &open_err.code,
                    total_ms,
                    vec![AttemptOutcomeRecord {
                        attempt_number: 1,
                        provider_id: target.provider_id.clone(),
                        model_id: target.model.model_id.clone(),
                        outcome: AttemptOutcome::Failed,
                        error_code: Some(prov_err.code().to_owned()),
                        duration_ms: attempt_ms,
                    }],
                )
                .await;

                return (status, Json(open_err.to_envelope(&request_id))).into_response();
            }
        };

        let sse_state = StreamState {
            inner: provider_stream,
            db: state.db.clone(),
            principal,
            request_id,
            requested_model,
            provider_id: target.provider_id,
            model_id: target.model.model_id,
            completion_id: generate_completion_id(),
            created: OffsetDateTime::now_utc().unix_timestamp(),
            started,
            attempt_started,
            sent_first_chunk: false,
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
                    if let Some(u) = chunk.usage.clone() {
                        st.last_usage = Some(u);
                    }
                    let include_role = !st.sent_first_chunk;
                    st.sent_first_chunk = true;

                    let dto = from_canonical_chunk(
                        &st.completion_id,
                        st.created,
                        &st.provider_id,
                        &st.model_id,
                        include_role,
                        &chunk,
                        &st.request_id,
                    );
                    let data = serde_json::to_string(&dto).unwrap_or_else(|_| "{}".to_owned());
                    Some((Ok::<Event, Infallible>(Event::default().data(data)), st))
                }
                Some(Err(prov_err)) => {
                    // Mid-stream failure: NEVER restart on another provider and NEVER emit [DONE]
                    // (PRD Section 8.3). Emit a structured SSE `error` event and persist failure.
                    st.done = true;
                    st.finalized = true;

                    let (_, open_err) = map_provider_error(&prov_err);
                    let total_ms = elapsed_ms(st.started);
                    let attempt_ms = elapsed_ms(st.attempt_started);

                    let exec = GatewayExecutionRecord {
                        request_id: st.request_id.as_str().to_owned(),
                        workspace_id: st.principal.workspace_id.clone(),
                        project_id: st.principal.project_id.clone(),
                        api_key_id: Some(st.principal.key_id.clone()),
                        conversation_id: None,
                        requested_model: st.requested_model.clone(),
                        resolved_provider_id: Some(st.provider_id.clone()),
                        resolved_model_id: Some(st.model_id.clone()),
                        stream: true,
                        status: RequestOutcomeStatus::Failed,
                        error_code: Some(open_err.code.clone()),
                        http_status: StatusCode::OK.as_u16(),
                        duration_ms: total_ms,
                        attempts: vec![AttemptOutcomeRecord {
                            attempt_number: 1,
                            provider_id: st.provider_id.clone(),
                            model_id: st.model_id.clone(),
                            outcome: AttemptOutcome::StreamInterrupted,
                            error_code: Some(prov_err.code().to_owned()),
                            duration_ms: attempt_ms,
                        }],
                        usage: st.last_usage.clone(),
                    };

                    if let Err(err) = UsageService::record_execution(&st.db, &exec).await {
                        warn!(
                            request_id = %st.request_id,
                            error = %err,
                            "Failed to persist interrupted stream record"
                        );
                    }

                    warn!(
                        request_id = %st.request_id,
                        provider_id = %st.provider_id,
                        model_id = %st.model_id,
                        error_code = %open_err.code,
                        "Gateway SSE stream interrupted mid-flight"
                    );

                    let err_json = serde_json::to_string(&open_err.to_envelope(&st.request_id))
                        .unwrap_or_else(|_| "{}".to_owned());
                    Some((
                        Ok::<Event, Infallible>(Event::default().event("error").data(err_json)),
                        st,
                    ))
                }
                None => {
                    // Clean stream completion: persist Succeeded + usage BEFORE yielding [DONE].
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

                    let exec = GatewayExecutionRecord {
                        request_id: st.request_id.as_str().to_owned(),
                        workspace_id: st.principal.workspace_id.clone(),
                        project_id: st.principal.project_id.clone(),
                        api_key_id: Some(st.principal.key_id.clone()),
                        conversation_id: None,
                        requested_model: st.requested_model.clone(),
                        resolved_provider_id: Some(st.provider_id.clone()),
                        resolved_model_id: Some(st.model_id.clone()),
                        stream: true,
                        status: RequestOutcomeStatus::Succeeded,
                        error_code: None,
                        http_status: StatusCode::OK.as_u16(),
                        duration_ms: total_ms,
                        attempts: vec![AttemptOutcomeRecord {
                            attempt_number: 1,
                            provider_id: st.provider_id.clone(),
                            model_id: st.model_id.clone(),
                            outcome: AttemptOutcome::Succeeded,
                            error_code: None,
                            duration_ms: attempt_ms,
                        }],
                        usage: Some(final_usage),
                    };

                    if let Err(err) = UsageService::record_execution(&st.db, &exec).await {
                        warn!(
                            request_id = %st.request_id,
                            error = %err,
                            "Failed to persist completed stream record"
                        );
                    }

                    info!(
                        request_id = %st.request_id,
                        workspace_id = %st.principal.workspace_id,
                        project_id = %st.principal.project_id,
                        provider_id = %st.provider_id,
                        model_id = %st.model_id,
                        stream = true,
                        duration_ms = total_ms,
                        "Gateway SSE stream completed"
                    );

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
}

struct StreamState {
    inner: ProviderStream,
    db: Database,
    principal: ApiKeyPrincipal,
    request_id: RequestId,
    requested_model: String,
    provider_id: String,
    model_id: String,
    completion_id: String,
    created: i64,
    started: Instant,
    attempt_started: Instant,
    sent_first_chunk: bool,
    last_usage: Option<TokenUsage>,
    done: bool,
    finalized: bool,
}

impl Drop for StreamState {
    fn drop(&mut self) {
        if self.finalized {
            return;
        }
        // Client cancelled/disconnected mid-stream: persist cancellation asynchronously.
        let db = self.db.clone();
        let exec = GatewayExecutionRecord {
            request_id: self.request_id.as_str().to_owned(),
            workspace_id: self.principal.workspace_id.clone(),
            project_id: self.principal.project_id.clone(),
            api_key_id: Some(self.principal.key_id.clone()),
            conversation_id: None,
            requested_model: self.requested_model.clone(),
            resolved_provider_id: Some(self.provider_id.clone()),
            resolved_model_id: Some(self.model_id.clone()),
            stream: true,
            status: RequestOutcomeStatus::Cancelled,
            error_code: Some("client_cancelled".to_owned()),
            http_status: StatusCode::OK.as_u16(),
            duration_ms: elapsed_ms(self.started),
            attempts: vec![AttemptOutcomeRecord {
                attempt_number: 1,
                provider_id: self.provider_id.clone(),
                model_id: self.model_id.clone(),
                outcome: AttemptOutcome::StreamInterrupted,
                error_code: Some("client_cancelled".to_owned()),
                duration_ms: elapsed_ms(self.attempt_started),
            }],
            usage: self.last_usage.clone(),
        };

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = UsageService::record_execution(&db, &exec).await;
            });
        }
    }
}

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
    Query(query): Query<UsageRequestsQuery>,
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
) -> Result<Vec<ResolvedModelTarget>, open_storage::StorageError> {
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

    let mut targets = Vec::new();
    for m in models {
        if !m.is_enabled || !m.is_available || !connected_providers.contains(&m.provider_id) {
            continue;
        }
        let Ok(adapter) = state.registry.resolve_connectable_adapter(&m.provider_id) else {
            continue;
        };
        let capabilities =
            serde_json::from_str::<ModelCapabilities>(&m.capabilities_json).unwrap_or_default();
        targets.push(ResolvedModelTarget {
            provider_id: m.provider_id.clone(),
            model: m,
            adapter,
            capabilities,
        });
    }

    Ok(targets)
}

fn resolve_requested_model(
    requested: &str,
    mut active_models: Vec<ResolvedModelTarget>,
) -> Result<ResolvedModelTarget, (StatusCode, OpenError)> {
    if requested.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            OpenError::new(ErrorKind::Validation, "Field 'model' cannot be empty")
                .with_code("invalid_model"),
        ));
    }

    if requested == ALIAS_OPEN_AUTO {
        if let Some(first) = active_models.into_iter().next() {
            return Ok(first);
        }
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            OpenError::new(
                ErrorKind::ProviderUnavailable,
                "No connected and enabled provider models are available for 'open-auto'",
            )
            .with_code("no_available_models"),
        ));
    }

    if let Some((provider_id, model_id)) = requested.split_once('/') {
        if let Some(pos) = active_models
            .iter()
            .position(|t| t.provider_id == provider_id && t.model.model_id == model_id)
        {
            return Ok(active_models.swap_remove(pos));
        }
        return Err((
            StatusCode::NOT_FOUND,
            OpenError::new(
                ErrorKind::Validation,
                format!("Model '{requested}' is not available on any connected provider"),
            )
            .with_code("model_not_found"),
        ));
    }

    let matches: Vec<usize> = active_models
        .iter()
        .enumerate()
        .filter_map(|(i, t)| (t.model.model_id == requested).then_some(i))
        .collect();

    match matches.as_slice() {
        [idx] => Ok(active_models.swap_remove(*idx)),
        [] => Err((
            StatusCode::NOT_FOUND,
            OpenError::new(
                ErrorKind::Validation,
                format!("Model '{requested}' is not available on any connected provider"),
            )
            .with_code("model_not_found"),
        )),
        _ => Err((
            StatusCode::BAD_REQUEST,
            OpenError::new(
                ErrorKind::Validation,
                format!(
                    "Model '{requested}' matches multiple connected providers; specify '<provider_id>/<model_id>'"
                ),
            )
            .with_code("ambiguous_model"),
        )),
    }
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
        conversation_id: None,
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
