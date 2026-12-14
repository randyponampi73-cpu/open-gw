use std::sync::Arc;

use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use open_auth::{AuthError, AuthService};
use open_conversation::{ConversationMessageView, ConversationService};
use open_core::{
    ActorType, AppMode, AuditLogId, AuditOutcome, ErrorKind, OpenError, Permission, RequestId,
    VERSION,
};
use open_identity::{IdentityError, IdentityService, SetupRequest};
use open_router::{RouteTarget, RouterError, RouterService, RoutingMode, RoutingPolicyConfig};
use open_security::generate_master_key_file;
use open_storage::{
    BackupReport, ConversationRecord, NewAuditLog, ProviderCooldownRecord, RequestLogRecord,
    UsageSummaryRow,
};
use open_usage::UsageService;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::{error, info};

use crate::admin_api::{
    SESSION_COOKIE_NAME, auth_error_response, require_session, require_session_and_csrf,
};
use crate::http::AppState;

/// Mounts setup wizard, dashboard overview, workspace conversations, routing policies,
/// settings, and verified SQLite backup endpoints under `/admin/api/*`.
pub fn build_ops_routes() -> Router<AppState> {
    Router::new()
        .route("/admin/api/setup/status", get(setup_status_handler))
        .route("/admin/api/setup", post(web_setup_handler))
        .route("/admin/api/overview", get(overview_handler))
        .route("/admin/api/conversations", get(admin_conversations_handler))
        .route(
            "/admin/api/conversations/{conversation_id}/messages",
            get(admin_conversation_messages_handler),
        )
        .route(
            "/admin/api/conversations/{conversation_id}",
            delete(admin_delete_conversation_handler),
        )
        .route(
            "/admin/api/projects/{project_id}/routing-policy",
            get(get_routing_policy_handler).put(put_routing_policy_handler),
        )
        .route("/admin/api/routing/cooldowns", get(list_cooldowns_handler))
        .route("/admin/api/settings", get(settings_handler))
        .route("/admin/api/backups", post(create_backup_handler))
}

#[derive(Debug, Serialize)]
struct SetupStatusResponse {
    initialized: bool,
    web_setup_allowed: bool,
    mode: AppMode,
    version: String,
}

#[derive(Debug, Deserialize)]
struct WebSetupRequest {
    username: Option<String>,
    email: Option<String>,
    password: String,
    workspace_name: Option<String>,
    project_name: Option<String>,
    #[serde(default = "default_true")]
    create_default_api_key: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize)]
struct WebSetupResponse {
    username: String,
    workspace_id: String,
    project_id: String,
    active_key_id: String,
    csrf_token: String,
    expires_at: String,
    /// Shown ONCE when `create_default_api_key` is true; never stored in plaintext.
    #[serde(skip_serializing_if = "Option::is_none")]
    starter_api_key: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OverviewQuery {
    project_id: Option<String>,
}

#[derive(Debug, Serialize)]
struct OverviewResponse {
    version: String,
    mode: AppMode,
    schema_version: String,
    database_status: String,
    workspace_id: String,
    active_project_id: Option<String>,
    counts: OverviewCounts,
    usage: UsageSummaryRow,
    recent_requests: Vec<RequestLogRecord>,
    cooldowns: Vec<ProviderCooldownRecord>,
}

#[derive(Debug, Serialize)]
struct OverviewCounts {
    projects: usize,
    api_keys: usize,
    providers_catalog: usize,
    providers_connected: usize,
    models_available: usize,
    conversations: usize,
}

#[derive(Debug, Deserialize)]
struct ConversationsQuery {
    project_id: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct AdminConversationsResponse {
    conversations: Vec<ConversationRecord>,
}

#[derive(Debug, Serialize)]
struct AdminConversationMessagesResponse {
    conversation: ConversationRecord,
    messages: Vec<ConversationMessageView>,
}

#[derive(Debug, Deserialize)]
struct UpsertRoutingPolicyRequest {
    name: Option<String>,
    mode: RoutingMode,
    #[serde(default)]
    targets: Vec<RouteTarget>,
    max_retries: Option<u32>,
    cooldown_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
struct RoutingPolicyResponse {
    project_id: String,
    policy: RoutingPolicyConfig,
}

#[derive(Debug, Serialize)]
struct CooldownsResponse {
    cooldowns: Vec<ProviderCooldownRecord>,
}

#[derive(Debug, Serialize)]
struct SettingsResponse {
    version: String,
    mode: AppMode,
    max_body_bytes: usize,
    request_timeout_secs: u64,
    session_ttl_hours: u64,
    cookie_secure: bool,
    master_key_configured: bool,
    active_key_id: Option<String>,
    allowed_origins: Vec<String>,
}

#[derive(Debug, Serialize)]
struct BackupResponse {
    backup: BackupReport,
}

async fn setup_status_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
) -> Response {
    match state.db.count_admins().await {
        Ok(admins) => {
            let initialized = admins > 0;
            let body = SetupStatusResponse {
                initialized,
                web_setup_allowed: !initialized && state.mode == AppMode::Local,
                mode: state.mode,
                version: VERSION.to_owned(),
            };
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(err) => {
            error!(request_id = %request_id, error = %err, "Failed to query setup status");
            let public = OpenError::new(ErrorKind::Database, "Storage is temporarily unavailable")
                .with_code("storage_unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(public.to_envelope(&request_id)),
            )
                .into_response()
        }
    }
}

/// One-click local browser setup wizard endpoint.
/// Strictly blocked in Server Mode and immediately returns `409 Conflict` once initialized.
async fn web_setup_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Json(payload): Json<WebSetupRequest>,
) -> Response {
    if state.mode != AppMode::Local {
        let err = OpenError::new(
            ErrorKind::Authorization,
            "Browser setup wizard is only available in Local Mode; use `open-gw setup` in Server Mode",
        )
        .with_code("web_setup_disabled");
        return (StatusCode::FORBIDDEN, Json(err.to_envelope(&request_id))).into_response();
    }

    match state.db.count_admins().await {
        Ok(n) if n > 0 => {
            let err = OpenError::new(
                ErrorKind::Validation,
                "OPEN is already initialized; sign in with your administrator account",
            )
            .with_code("already_initialized");
            return (StatusCode::CONFLICT, Json(err.to_envelope(&request_id))).into_response();
        }
        Ok(_) => {}
        Err(err) => {
            error!(request_id = %request_id, error = %err, "Failed checking admin count");
            let public = OpenError::new(ErrorKind::Database, "Storage is temporarily unavailable")
                .with_code("storage_unavailable");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(public.to_envelope(&request_id)),
            )
                .into_response();
        }
    }

    let keyring = match state.current_keyring() {
        Some(existing) => existing,
        None => match generate_master_key_file(&state.master_key_file) {
            Ok(ring) => {
                let shared = Arc::new(ring);
                state.set_keyring(Arc::clone(&shared));
                shared
            }
            Err(err) => {
                error!(request_id = %request_id, error = %err, "Failed generating master key during web setup");
                let public = OpenError::new(
                    ErrorKind::Internal,
                    "Failed to initialize encryption master key",
                )
                .with_code("master_key_init_failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(public.to_envelope(&request_id)),
                )
                    .into_response();
            }
        },
    };

    let username = payload
        .username
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("admin")
        .to_owned();
    let workspace_name = payload
        .workspace_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Default Workspace")
        .to_owned();
    let project_name = payload
        .project_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Default Project")
        .to_owned();

    let setup_res = match IdentityService::bootstrap_setup(
        &state.db,
        &keyring,
        SetupRequest {
            username: username.clone(),
            email: payload.email,
            workspace_name,
            project_name,
        },
        &payload.password,
    )
    .await
    {
        Ok(r) => r,
        Err(IdentityError::Validation(msg)) => {
            let err = OpenError::new(ErrorKind::Validation, msg).with_code("invalid_setup");
            return (StatusCode::BAD_REQUEST, Json(err.to_envelope(&request_id))).into_response();
        }
        Err(IdentityError::AlreadyInitialized) => {
            let err = OpenError::new(ErrorKind::Validation, "OPEN is already initialized")
                .with_code("already_initialized");
            return (StatusCode::CONFLICT, Json(err.to_envelope(&request_id))).into_response();
        }
        Err(err) => {
            error!(request_id = %request_id, error = %err, "Web setup bootstrap failed");
            let public = OpenError::new(ErrorKind::Internal, "Setup failed unexpectedly")
                .with_code("setup_failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(public.to_envelope(&request_id)),
            )
                .into_response();
        }
    };

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let login = match AuthService::login_with_password(
        &state.db,
        &username,
        &payload.password,
        state.security.session_ttl_hours,
        user_agent,
        None,
        Some(request_id.as_str().to_owned()),
    )
    .await
    {
        Ok(l) => l,
        Err(err) => return auth_error_response(err, &request_id),
    };

    let starter_api_key = if payload.create_default_api_key {
        AuthService::create_api_key(
            &state.db,
            &setup_res.workspace.id,
            &setup_res.project.id,
            Some(setup_res.admin_user_id.as_str()),
            "starter-key",
            &[],
            None,
            Some(request_id.as_str().to_owned()),
            None,
        )
        .await
        .ok()
        .map(|k| k.plaintext_key.expose_secret().to_owned())
    } else {
        None
    };

    info!(
        request_id = %request_id,
        workspace_id = %setup_res.workspace.id,
        project_id = %setup_res.project.id,
        "Completed one-click Local Mode browser setup"
    );

    let max_age = state.security.session_ttl_hours.saturating_mul(3600);
    let secure_flag = if state.security.cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let cookie_val = format!(
        "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure_flag}",
        login.session_token.expose_secret()
    );

    let body = WebSetupResponse {
        username: setup_res.admin_username,
        workspace_id: setup_res.workspace.id,
        project_id: setup_res.project.id,
        active_key_id: setup_res.active_key_id,
        csrf_token: login.csrf_token.expose_secret().to_owned(),
        expires_at: login.expires_at,
        starter_api_key,
    };

    let mut resp = (StatusCode::CREATED, Json(body)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn overview_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Query(query): Query<OverviewQuery>,
) -> Response {
    let principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    let ws_id = &principal.default_workspace_id;
    let health = match state.db.health_check().await {
        Ok(h) => h,
        Err(err) => return auth_error_response(AuthError::Storage(err), &request_id),
    };

    let projects = state
        .db
        .list_projects_in_workspace(ws_id)
        .await
        .unwrap_or_default();
    let active_project_id = query
        .project_id
        .filter(|pid| projects.iter().any(|p| &p.id == pid))
        .or_else(|| projects.first().map(|p| p.id.clone()));

    let mut total_api_keys = 0usize;
    for p in &projects {
        if let Ok(keys) = state.db.list_api_keys_in_project(ws_id, &p.id).await {
            total_api_keys += keys.iter().filter(|k| k.revoked_at.is_none()).count();
        }
    }

    let connections = state
        .db
        .list_provider_connections_in_workspace(ws_id)
        .await
        .unwrap_or_default();
    let providers_connected = connections
        .iter()
        .filter(|c| c.status == "connected")
        .count();
    let models = state
        .db
        .list_provider_models_in_workspace(ws_id, None)
        .await
        .unwrap_or_default();
    let models_available = models
        .iter()
        .filter(|m| m.is_enabled && m.is_available)
        .count();
    let conversations = state
        .db
        .list_conversations_in_workspace(ws_id, active_project_id.as_deref(), 200, 0)
        .await
        .unwrap_or_default();
    let cooldowns = state
        .db
        .list_provider_cooldowns_in_workspace(ws_id)
        .await
        .unwrap_or_default();

    let (usage, recent_requests) = if let Some(ref pid) = active_project_id {
        let u = UsageService::get_summary(&state.db, ws_id, pid)
            .await
            .map(|r| r.summary)
            .unwrap_or_else(|_| empty_usage_summary());
        let r = UsageService::list_requests(&state.db, ws_id, pid, 15, 0)
            .await
            .map(|x| x.requests)
            .unwrap_or_default();
        (u, r)
    } else {
        (empty_usage_summary(), Vec::new())
    };

    let body = OverviewResponse {
        version: VERSION.to_owned(),
        mode: state.mode,
        schema_version: health.schema_version,
        database_status: format!("{:?}", health.status).to_ascii_lowercase(),
        workspace_id: ws_id.clone(),
        active_project_id,
        counts: OverviewCounts {
            projects: projects.len(),
            api_keys: total_api_keys,
            providers_catalog: state.registry.list_catalog().len(),
            providers_connected,
            models_available,
            conversations: conversations.len(),
        },
        usage,
        recent_requests,
        cooldowns,
    };

    (StatusCode::OK, Json(body)).into_response()
}

async fn admin_conversations_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Query(query): Query<ConversationsQuery>,
) -> Response {
    let principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    match state
        .db
        .list_conversations_in_workspace(
            &principal.default_workspace_id,
            query.project_id.as_deref(),
            query.limit.unwrap_or(50),
            query.offset.unwrap_or(0),
        )
        .await
    {
        Ok(conversations) => (
            StatusCode::OK,
            Json(AdminConversationsResponse { conversations }),
        )
            .into_response(),
        Err(err) => auth_error_response(AuthError::Storage(err), &request_id),
    }
}

async fn admin_conversation_messages_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
) -> Response {
    let principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    let conv = match state
        .db
        .find_conversation_in_workspace(&principal.default_workspace_id, &conversation_id)
        .await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            let err = OpenError::new(ErrorKind::Validation, "Conversation not found")
                .with_code("conversation_not_found");
            return (StatusCode::NOT_FOUND, Json(err.to_envelope(&request_id))).into_response();
        }
        Err(err) => return auth_error_response(AuthError::Storage(err), &request_id),
    };

    match ConversationService::list_messages(
        &state.db,
        &conv.workspace_id,
        &conv.project_id,
        &conv.id,
        200,
        0,
    )
    .await
    {
        Ok(messages) => (
            StatusCode::OK,
            Json(AdminConversationMessagesResponse {
                conversation: conv,
                messages,
            }),
        )
            .into_response(),
        Err(_) => {
            let err = OpenError::new(ErrorKind::Database, "Failed to load conversation messages")
                .with_code("storage_unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(err.to_envelope(&request_id)),
            )
                .into_response()
        }
    }
}

async fn admin_delete_conversation_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(conversation_id): Path<String>,
) -> Response {
    let principal = match require_session_and_csrf(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    let conv = match state
        .db
        .find_conversation_in_workspace(&principal.default_workspace_id, &conversation_id)
        .await
    {
        Ok(Some(c)) => c,
        Ok(None) => {
            let err = OpenError::new(ErrorKind::Validation, "Conversation not found")
                .with_code("conversation_not_found");
            return (StatusCode::NOT_FOUND, Json(err.to_envelope(&request_id))).into_response();
        }
        Err(err) => return auth_error_response(AuthError::Storage(err), &request_id),
    };

    match ConversationService::delete(&state.db, &conv.workspace_id, &conv.project_id, &conv.id)
        .await
    {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "deleted": true, "conversation_id": conv.id })),
        )
            .into_response(),
        Err(_) => {
            let err = OpenError::new(ErrorKind::Database, "Failed to delete conversation")
                .with_code("storage_unavailable");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(err.to_envelope(&request_id)),
            )
                .into_response()
        }
    }
}

async fn get_routing_policy_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> Response {
    let principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    if let Err(err) = AuthService::authorize_workspace_action(
        &state.db,
        &principal,
        &principal.default_workspace_id,
        Permission::ManageProjects,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    match state
        .db
        .find_project_in_workspace(&principal.default_workspace_id, &project_id)
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => {
            return auth_error_response(
                AuthError::NotFound("project not found".into()),
                &request_id,
            );
        }
        Err(err) => return auth_error_response(AuthError::Storage(err), &request_id),
    }

    match RouterService::get_active_policy(&state.db, &principal.default_workspace_id, &project_id)
        .await
    {
        Ok(opt) => {
            let policy = opt.unwrap_or(RoutingPolicyConfig {
                name: "default".to_owned(),
                mode: RoutingMode::Priority,
                targets: Vec::new(),
                max_retries: 1,
                cooldown_secs: 30,
            });
            (
                StatusCode::OK,
                Json(RoutingPolicyResponse { project_id, policy }),
            )
                .into_response()
        }
        Err(err) => router_error_response(err, &request_id),
    }
}

async fn put_routing_policy_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
    Json(payload): Json<UpsertRoutingPolicyRequest>,
) -> Response {
    let principal = match require_session_and_csrf(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    if let Err(err) = AuthService::authorize_workspace_action(
        &state.db,
        &principal,
        &principal.default_workspace_id,
        Permission::ManageProjects,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    match state
        .db
        .find_project_in_workspace(&principal.default_workspace_id, &project_id)
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => {
            return auth_error_response(
                AuthError::NotFound("project not found".into()),
                &request_id,
            );
        }
        Err(err) => return auth_error_response(AuthError::Storage(err), &request_id),
    }

    let cfg = RoutingPolicyConfig {
        name: payload
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("default")
            .to_owned(),
        mode: payload.mode,
        targets: payload.targets,
        max_retries: payload.max_retries.unwrap_or(1),
        cooldown_secs: payload.cooldown_secs.unwrap_or(30),
    };

    match RouterService::upsert_policy(
        &state.db,
        &principal.default_workspace_id,
        &project_id,
        &cfg,
    )
    .await
    {
        Ok(_) => {
            let _ = state
                .db
                .append_audit_log(&NewAuditLog {
                    id: AuditLogId::generate().as_str().to_owned(),
                    workspace_id: Some(principal.default_workspace_id.clone()),
                    project_id: Some(project_id.clone()),
                    actor_type: ActorType::User.as_str().to_owned(),
                    actor_id: Some(principal.user.id.clone()),
                    action: "routing.policy_updated".to_owned(),
                    resource_type: "routing_policy".to_owned(),
                    resource_id: Some(cfg.name.clone()),
                    outcome: AuditOutcome::Success.as_str().to_owned(),
                    request_id: Some(request_id.as_str().to_owned()),
                    ip_addr: None,
                    detail_json: format!(
                        "{{\"mode\":\"{}\",\"targets\":{}}}",
                        cfg.mode.as_str(),
                        cfg.targets.len()
                    ),
                })
                .await;
            (
                StatusCode::OK,
                Json(RoutingPolicyResponse {
                    project_id,
                    policy: cfg,
                }),
            )
                .into_response()
        }
        Err(err) => router_error_response(err, &request_id),
    }
}

async fn list_cooldowns_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    match state
        .db
        .list_provider_cooldowns_in_workspace(&principal.default_workspace_id)
        .await
    {
        Ok(cooldowns) => (StatusCode::OK, Json(CooldownsResponse { cooldowns })).into_response(),
        Err(err) => auth_error_response(AuthError::Storage(err), &request_id),
    }
}

async fn settings_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let _principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    let active_key_id = state
        .current_keyring()
        .map(|ring| ring.active_key_id().to_owned());

    let body = SettingsResponse {
        version: VERSION.to_owned(),
        mode: state.mode,
        max_body_bytes: state.max_body_bytes,
        request_timeout_secs: state.request_timeout.as_secs(),
        session_ttl_hours: state.security.session_ttl_hours,
        cookie_secure: state.security.cookie_secure,
        master_key_configured: active_key_id.is_some(),
        active_key_id,
        allowed_origins: state.security.allowed_origins.clone(),
    };
    (StatusCode::OK, Json(body)).into_response()
}

async fn create_backup_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_session_and_csrf(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    if let Err(err) = AuthService::authorize_workspace_action(
        &state.db,
        &principal,
        &principal.default_workspace_id,
        Permission::ManageProviders,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    let ts = OffsetDateTime::now_utc().unix_timestamp();
    let suffix_id = AuditLogId::generate();
    let unique = &suffix_id.as_str()[4..12];
    let dest = state
        .data_dir
        .join("backups")
        .join(format!("open-backup-{ts}-{unique}.db"));

    match state.db.backup_to_path(&dest).await {
        Ok(backup) => {
            let _ = state
                .db
                .append_audit_log(&NewAuditLog {
                    id: AuditLogId::generate().as_str().to_owned(),
                    workspace_id: Some(principal.default_workspace_id.clone()),
                    project_id: None,
                    actor_type: ActorType::User.as_str().to_owned(),
                    actor_id: Some(principal.user.id.clone()),
                    action: "system.backup_created".to_owned(),
                    resource_type: "database_backup".to_owned(),
                    resource_id: None,
                    outcome: AuditOutcome::Success.as_str().to_owned(),
                    request_id: Some(request_id.as_str().to_owned()),
                    ip_addr: None,
                    detail_json: format!(
                        "{{\"size_bytes\":{},\"schema_version\":\"{}\"}}",
                        backup.size_bytes, backup.schema_version
                    ),
                })
                .await;
            (StatusCode::CREATED, Json(BackupResponse { backup })).into_response()
        }
        Err(err) => {
            error!(request_id = %request_id, error = %err, "Failed creating live SQLite backup");
            let public = OpenError::new(ErrorKind::Database, "Failed to create database backup")
                .with_code("backup_failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(public.to_envelope(&request_id)),
            )
                .into_response()
        }
    }
}

fn router_error_response(err: RouterError, request_id: &RequestId) -> Response {
    let (status, public) = match err {
        RouterError::Validation(msg) => (
            StatusCode::BAD_REQUEST,
            OpenError::new(ErrorKind::Validation, msg).with_code("invalid_routing_policy"),
        ),
        RouterError::IdempotencyConflict => (
            StatusCode::CONFLICT,
            OpenError::new(
                ErrorKind::Validation,
                "Idempotency-Key reused with a different request payload",
            )
            .with_code("idempotency_key_conflict"),
        ),
        RouterError::Storage(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            OpenError::new(ErrorKind::Database, "Storage is temporarily unavailable")
                .with_code("storage_unavailable"),
        ),
    };
    (status, Json(public.to_envelope(request_id))).into_response()
}

const fn empty_usage_summary() -> UsageSummaryRow {
    UsageSummaryRow {
        total_requests: 0,
        succeeded_requests: 0,
        failed_requests: 0,
        cancelled_requests: 0,
        reported_events: 0,
        estimated_events: 0,
        unknown_events: 0,
        prompt_tokens: None,
        completion_tokens: None,
        total_tokens: None,
    }
}
