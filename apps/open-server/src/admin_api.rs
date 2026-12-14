use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use open_auth::{ApiKeyPrincipal, AuthError, AuthService, SessionPrincipal};
use open_core::{ActorType, AuditLogId, AuditOutcome, ErrorKind, OpenError, Permission, RequestId};
use open_identity::{IdentityError, IdentityService};
use open_storage::{ApiKeyRecord, AuditLogRecord, NewAuditLog, ProjectRecord, UserRecord};
use serde::{Deserialize, Serialize};

use crate::http::AppState;

pub const SESSION_COOKIE_NAME: &str = "open_session";
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Mounts `/admin/api/*` (session + CSRF auth, NEVER API key) and `/v1/auth/whoami` (API key auth).
pub fn build_api_routes() -> Router<AppState> {
    Router::new()
        .route("/admin/api/auth/login", post(login_handler))
        .route("/admin/api/auth/logout", post(logout_handler))
        .route("/admin/api/auth/me", get(me_handler))
        .route(
            "/admin/api/projects",
            get(list_projects_handler).post(create_project_handler),
        )
        .route(
            "/admin/api/projects/{project_id}/api-keys",
            get(list_api_keys_handler).post(create_api_key_handler),
        )
        .route(
            "/admin/api/projects/{project_id}/api-keys/{key_id}",
            delete(revoke_api_key_handler),
        )
        .route("/admin/api/audit-logs", get(list_audit_logs_handler))
        .route("/v1/auth/whoami", get(api_key_whoami_handler))
}

#[derive(Debug, Deserialize)]
struct LoginRequest {
    username: String,
    password: String,
}

#[derive(Debug, Serialize)]
struct LoginResponse {
    user: UserRecord,
    workspace_id: String,
    csrf_token: String,
    expires_at: String,
}

#[derive(Debug, Serialize)]
struct MeResponse {
    user: UserRecord,
    workspace_id: String,
    expires_at: String,
}

#[derive(Debug, Deserialize)]
struct CreateProjectRequest {
    slug: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct CreateApiKeyRequest {
    name: String,
    #[serde(default)]
    scopes: Vec<String>,
    expires_in_days: Option<u64>,
}

#[derive(Debug, Serialize)]
struct CreateApiKeyResponse {
    key: ApiKeyRecord,
    /// Returned ONCE on creation and never stored or shown again.
    api_key: String,
}

#[derive(Debug, Deserialize)]
struct AuditLogQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Debug, Serialize)]
struct ProjectsListResponse {
    projects: Vec<ProjectRecord>,
}

#[derive(Debug, Serialize)]
struct ApiKeysListResponse {
    api_keys: Vec<ApiKeyRecord>,
}

#[derive(Debug, Serialize)]
struct AuditLogsListResponse {
    audit_logs: Vec<AuditLogRecord>,
}

#[derive(Debug, Serialize)]
struct WhoamiResponse {
    principal: ApiKeyPrincipal,
}

async fn login_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Json(payload): Json<LoginRequest>,
) -> Response {
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    match AuthService::login_with_password(
        &state.db,
        &payload.username,
        &payload.password,
        state.security.session_ttl_hours,
        user_agent,
        None,
        Some(request_id.as_str().to_owned()),
    )
    .await
    {
        Ok(outcome) => {
            let max_age = state.security.session_ttl_hours.saturating_mul(3600);
            let secure_flag = if state.security.cookie_secure {
                "; Secure"
            } else {
                ""
            };
            let cookie_val = format!(
                "{SESSION_COOKIE_NAME}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure_flag}",
                outcome.session_token.expose_secret()
            );

            let body = LoginResponse {
                user: outcome.user,
                workspace_id: outcome.workspace_id,
                csrf_token: outcome.csrf_token.expose_secret().to_owned(),
                expires_at: outcome.expires_at,
            };

            let mut resp = (StatusCode::OK, Json(body)).into_response();
            if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
                resp.headers_mut().insert(header::SET_COOKIE, hv);
            }
            resp
        }
        Err(err) => auth_error_response(err, &request_id),
    }
}

async fn logout_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_session_and_csrf(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    if let Err(err) = AuthService::logout_session(
        &state.db,
        &principal,
        Some(request_id.as_str().to_owned()),
        None,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    let secure_flag = if state.security.cookie_secure {
        "; Secure"
    } else {
        ""
    };
    let clear_cookie = format!(
        "{SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{secure_flag}"
    );

    let mut resp = (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "logged_out" })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

async fn me_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    let body = MeResponse {
        user: principal.user,
        workspace_id: principal.default_workspace_id,
        expires_at: principal.expires_at,
    };
    (StatusCode::OK, Json(body)).into_response()
}

async fn list_projects_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    if let Err(err) = AuthService::authorize_workspace_action(
        &state.db,
        &principal,
        &principal.default_workspace_id,
        Permission::ReadProjects,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    match IdentityService::list_projects(&state.db, &principal.default_workspace_id).await {
        Ok(projects) => (StatusCode::OK, Json(ProjectsListResponse { projects })).into_response(),
        Err(err) => identity_error_response(err, &request_id),
    }
}

async fn create_project_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
    Json(payload): Json<CreateProjectRequest>,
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

    match IdentityService::create_project(
        &state.db,
        &principal.default_workspace_id,
        &payload.slug,
        &payload.name,
    )
    .await
    {
        Ok(project) => {
            let _ = state
                .db
                .append_audit_log(&NewAuditLog {
                    id: AuditLogId::generate().as_str().to_owned(),
                    workspace_id: Some(principal.default_workspace_id.clone()),
                    project_id: Some(project.id.clone()),
                    actor_type: ActorType::User.as_str().to_owned(),
                    actor_id: Some(principal.user.id.clone()),
                    action: "project.created".to_owned(),
                    resource_type: "project".to_owned(),
                    resource_id: Some(project.id.clone()),
                    outcome: AuditOutcome::Success.as_str().to_owned(),
                    request_id: Some(request_id.as_str().to_owned()),
                    ip_addr: None,
                    detail_json: format!("{{\"slug\":\"{}\"}}", project.slug),
                })
                .await;
            (StatusCode::CREATED, Json(project)).into_response()
        }
        Err(err) => identity_error_response(err, &request_id),
    }
}

async fn list_api_keys_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    if let Err(err) = AuthService::authorize_workspace_action(
        &state.db,
        &principal,
        &principal.default_workspace_id,
        Permission::ReadApiKeys,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    let project =
        match IdentityService::get_project(&state.db, &principal.default_workspace_id, &project_id)
            .await
        {
            Ok(p) => p,
            Err(err) => return identity_error_response(err, &request_id),
        };

    match state
        .db
        .list_api_keys_in_project(&principal.default_workspace_id, &project.id)
        .await
    {
        Ok(api_keys) => (StatusCode::OK, Json(ApiKeysListResponse { api_keys })).into_response(),
        Err(err) => auth_error_response(AuthError::Storage(err), &request_id),
    }
}

async fn create_api_key_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(project_id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<CreateApiKeyRequest>,
) -> Response {
    let principal = match require_session_and_csrf(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    if let Err(err) = AuthService::authorize_workspace_action(
        &state.db,
        &principal,
        &principal.default_workspace_id,
        Permission::ManageApiKeys,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    match AuthService::create_api_key(
        &state.db,
        &principal.default_workspace_id,
        &project_id,
        Some(&principal.user.id),
        &payload.name,
        &payload.scopes,
        payload.expires_in_days,
        Some(request_id.as_str().to_owned()),
        None,
    )
    .await
    {
        Ok(created) => {
            let body = CreateApiKeyResponse {
                key: created.record,
                api_key: created.plaintext_key.expose_secret().to_owned(),
            };
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Err(err) => auth_error_response(err, &request_id),
    }
}

async fn revoke_api_key_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path((project_id, key_id)): Path<(String, String)>,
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
        Permission::ManageApiKeys,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    let project =
        match IdentityService::get_project(&state.db, &principal.default_workspace_id, &project_id)
            .await
        {
            Ok(p) => p,
            Err(err) => return identity_error_response(err, &request_id),
        };

    match AuthService::revoke_api_key(
        &state.db,
        &principal.default_workspace_id,
        &project.id,
        &key_id,
        Some(&principal.user.id),
        Some(request_id.as_str().to_owned()),
        None,
    )
    .await
    {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "revoked", "key_id": key_id })),
        )
            .into_response(),
        Err(err) => auth_error_response(err, &request_id),
    }
}

async fn list_audit_logs_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Query(query): Query<AuditLogQuery>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_session(&state, &headers).await {
        Ok(p) => p,
        Err(err) => return auth_error_response(err, &request_id),
    };

    if let Err(err) = AuthService::authorize_workspace_action(
        &state.db,
        &principal,
        &principal.default_workspace_id,
        Permission::ReadAuditLogs,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    let limit = query.limit.unwrap_or(50);
    let offset = query.offset.unwrap_or(0);

    match state
        .db
        .list_audit_logs_in_workspace(&principal.default_workspace_id, limit, offset)
        .await
    {
        Ok(audit_logs) => {
            (StatusCode::OK, Json(AuditLogsListResponse { audit_logs })).into_response()
        }
        Err(err) => auth_error_response(AuthError::Storage(err), &request_id),
    }
}

/// Validates an OPEN API key (`Authorization: Bearer sk-open-...`) on `/v1/*` and returns its bound
/// workspace/project/scopes (never accepts session cookies).
async fn api_key_whoami_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    headers: HeaderMap,
) -> Response {
    let raw_bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));

    let Some(token) = raw_bearer else {
        let err = OpenError::new(
            ErrorKind::Authentication,
            "Missing or malformed Authorization Bearer token",
        )
        .with_code("missing_api_key");
        return (StatusCode::UNAUTHORIZED, Json(err.to_envelope(&request_id))).into_response();
    };

    match AuthService::authenticate_api_key(&state.db, token).await {
        Ok(principal) => (StatusCode::OK, Json(WhoamiResponse { principal })).into_response(),
        Err(err) => auth_error_response(err, &request_id),
    }
}

pub(crate) async fn require_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionPrincipal, AuthError> {
    let token = extract_cookie(headers, SESSION_COOKIE_NAME).ok_or(AuthError::Unauthenticated)?;
    AuthService::authenticate_session(&state.db, token).await
}

pub(crate) async fn require_session_and_csrf(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<SessionPrincipal, AuthError> {
    let principal = require_session(state, headers).await?;
    let csrf_header = headers.get(CSRF_HEADER_NAME).and_then(|v| v.to_str().ok());
    AuthService::verify_csrf(&principal, csrf_header)?;
    Ok(principal)
}

fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k.trim() == name
            {
                return Some(v.trim());
            }
        }
    }
    None
}

pub(crate) fn auth_error_response(err: AuthError, request_id: &RequestId) -> Response {
    let (status, public) = match err {
        AuthError::InvalidCredentials => (
            StatusCode::UNAUTHORIZED,
            OpenError::new(ErrorKind::Authentication, "Invalid username or password")
                .with_code("invalid_credentials"),
        ),
        AuthError::Unauthenticated => (
            StatusCode::UNAUTHORIZED,
            OpenError::new(ErrorKind::Authentication, "Authentication required")
                .with_code("unauthenticated"),
        ),
        AuthError::SessionExpired => (
            StatusCode::UNAUTHORIZED,
            OpenError::new(ErrorKind::Authentication, "Session has expired")
                .with_code("session_expired"),
        ),
        AuthError::SessionRevoked => (
            StatusCode::UNAUTHORIZED,
            OpenError::new(ErrorKind::Authentication, "Session has been revoked")
                .with_code("session_revoked"),
        ),
        AuthError::InvalidCsrf => (
            StatusCode::FORBIDDEN,
            OpenError::new(ErrorKind::Authorization, "Missing or invalid CSRF token")
                .with_code("invalid_csrf"),
        ),
        AuthError::InvalidApiKey => (
            StatusCode::UNAUTHORIZED,
            OpenError::new(
                ErrorKind::Authentication,
                "Invalid, expired, or revoked API key",
            )
            .with_code("invalid_api_key"),
        ),
        AuthError::Forbidden(msg) => (
            StatusCode::FORBIDDEN,
            OpenError::new(ErrorKind::Authorization, msg).with_code("forbidden"),
        ),
        AuthError::Validation(msg) => (
            StatusCode::BAD_REQUEST,
            OpenError::new(ErrorKind::Validation, msg).with_code("invalid_request"),
        ),
        AuthError::NotFound(msg) => (
            StatusCode::NOT_FOUND,
            OpenError::new(ErrorKind::Validation, msg).with_code("not_found"),
        ),
        AuthError::Security(_) | AuthError::Storage(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            OpenError::new(ErrorKind::Internal, "An internal error occurred")
                .with_code("internal_error"),
        ),
    };

    (status, Json(public.to_envelope(request_id))).into_response()
}

fn identity_error_response(err: IdentityError, request_id: &RequestId) -> Response {
    let (status, public) = match err {
        IdentityError::Validation(msg) => (
            StatusCode::BAD_REQUEST,
            OpenError::new(ErrorKind::Validation, msg).with_code("invalid_request"),
        ),
        IdentityError::NotFound(msg) => (
            StatusCode::NOT_FOUND,
            OpenError::new(ErrorKind::Validation, msg).with_code("not_found"),
        ),
        IdentityError::Conflict(msg) => (
            StatusCode::CONFLICT,
            OpenError::new(ErrorKind::Validation, msg).with_code("conflict"),
        ),
        IdentityError::AlreadyInitialized => (
            StatusCode::CONFLICT,
            OpenError::new(ErrorKind::Validation, "Resource already exists").with_code("conflict"),
        ),
        IdentityError::Security(_) | IdentityError::Storage(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            OpenError::new(ErrorKind::Internal, "An internal error occurred")
                .with_code("internal_error"),
        ),
    };
    (status, Json(public.to_envelope(request_id))).into_response()
}
