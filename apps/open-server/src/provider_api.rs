use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use open_auth::AuthService;
use open_core::{ErrorKind, OpenError, Permission, RequestId};
use open_oauth::{OAuthError, ProviderConnectionService};
use open_provider::ProviderManifest;
use open_security::SecretString;
use open_storage::{ProviderConnectionRecord, ProviderModelRecord};
use serde::{Deserialize, Serialize};

use crate::admin_api::{auth_error_response, require_session, require_session_and_csrf};
use crate::http::AppState;

/// Mounts `/admin/api/providers/*` (session + CSRF auth) and `/oauth/{provider_id}/callback` (PRD Section 12).
pub fn build_provider_routes() -> Router<AppState> {
    Router::new()
        .route("/admin/api/providers", get(list_providers_handler))
        .route(
            "/admin/api/providers/{provider_id}/connect",
            post(connect_provider_handler),
        )
        .route(
            "/admin/api/providers/{provider_id}/disconnect",
            post(disconnect_provider_handler),
        )
        .route(
            "/admin/api/providers/{provider_id}/test",
            post(test_provider_handler),
        )
        .route(
            "/admin/api/providers/{provider_id}/models",
            get(list_provider_models_handler),
        )
        .route(
            "/admin/api/providers/{provider_id}/oauth/start",
            post(start_oauth_handler),
        )
        .route(
            "/admin/api/providers/{provider_id}/oauth/refresh",
            post(refresh_oauth_handler),
        )
        .route("/oauth/{provider_id}/callback", get(oauth_callback_handler))
}

#[derive(Debug, Serialize)]
struct ProviderCatalogItem {
    manifest: ProviderManifest,
    connection_status: String,
    connection: Option<ProviderConnectionRecord>,
}

#[derive(Debug, Serialize)]
struct ProvidersListResponse {
    providers: Vec<ProviderCatalogItem>,
}

#[derive(Debug, Deserialize)]
struct ConnectByoRequest {
    api_key: String,
    display_name: Option<String>,
}

#[derive(Debug, Serialize)]
struct ConnectProviderResponse {
    connection: ProviderConnectionRecord,
    models: Vec<ProviderModelRecord>,
}

#[derive(Debug, Serialize)]
struct ProviderModelsResponse {
    provider_id: String,
    models: Vec<ProviderModelRecord>,
}

#[derive(Debug, Deserialize)]
struct StartOAuthRequest {
    redirect_uri: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OAuthCallbackQuery {
    state: Option<String>,
    code: Option<String>,
    error: Option<String>,
}

async fn list_providers_handler(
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
        Permission::ReadProviders,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    let connections = match state
        .db
        .list_provider_connections_in_workspace(&principal.default_workspace_id)
        .await
    {
        Ok(c) => c,
        Err(err) => return oauth_error_response(OAuthError::Storage(err), &request_id),
    };

    let providers = state
        .registry
        .list_catalog()
        .into_iter()
        .map(|manifest| {
            let conn = connections
                .iter()
                .find(|c| c.provider_id == manifest.id)
                .cloned();
            let status = if !manifest.is_connectable() {
                "unsupported".to_owned()
            } else {
                conn.as_ref()
                    .map_or_else(|| "not_connected".to_owned(), |c| c.status.clone())
            };
            ProviderCatalogItem {
                manifest: manifest.clone(),
                connection_status: status,
                connection: conn,
            }
        })
        .collect();

    (StatusCode::OK, Json(ProvidersListResponse { providers })).into_response()
}

async fn connect_provider_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    Json(payload): Json<ConnectByoRequest>,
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

    let Some(keyring) = state.current_keyring() else {
        return missing_master_key_response(&request_id);
    };

    let secret = SecretString::new(payload.api_key);
    match ProviderConnectionService::connect_byo_api_key(
        &state.db,
        &state.registry,
        &keyring,
        &principal.default_workspace_id,
        Some(&principal.user.id),
        &provider_id,
        payload.display_name.as_deref(),
        &secret,
        Some(request_id.as_str().to_owned()),
    )
    .await
    {
        Ok((connection, models)) => (
            StatusCode::OK,
            Json(ConnectProviderResponse { connection, models }),
        )
            .into_response(),
        Err(err) => oauth_error_response(err, &request_id),
    }
}

async fn disconnect_provider_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(provider_id): Path<String>,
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

    let Some(keyring) = state.current_keyring() else {
        return missing_master_key_response(&request_id);
    };

    match ProviderConnectionService::disconnect_provider(
        &state.db,
        &state.registry,
        &keyring,
        &principal.default_workspace_id,
        &provider_id,
        Some(&principal.user.id),
        Some(request_id.as_str().to_owned()),
    )
    .await
    {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "status": "disconnected", "provider_id": provider_id })),
        )
            .into_response(),
        Err(err) => oauth_error_response(err, &request_id),
    }
}

async fn test_provider_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(provider_id): Path<String>,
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

    let Some(keyring) = state.current_keyring() else {
        return missing_master_key_response(&request_id);
    };

    match ProviderConnectionService::test_connection(
        &state.db,
        &state.registry,
        &keyring,
        &principal.default_workspace_id,
        &provider_id,
    )
    .await
    {
        Ok(result) => (StatusCode::OK, Json(result)).into_response(),
        Err(err) => oauth_error_response(err, &request_id),
    }
}

async fn list_provider_models_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(provider_id): Path<String>,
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
        Permission::ReadModels,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    match state
        .db
        .list_provider_models_in_workspace(&principal.default_workspace_id, Some(&provider_id))
        .await
    {
        Ok(models) => (
            StatusCode::OK,
            Json(ProviderModelsResponse {
                provider_id,
                models,
            }),
        )
            .into_response(),
        Err(err) => oauth_error_response(OAuthError::Storage(err), &request_id),
    }
}

async fn start_oauth_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(provider_id): Path<String>,
    headers: HeaderMap,
    payload: Option<Json<StartOAuthRequest>>,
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

    let Some(keyring) = state.current_keyring() else {
        return missing_master_key_response(&request_id);
    };

    let requested_redirect = payload.and_then(|Json(p)| p.redirect_uri);
    match ProviderConnectionService::start_oauth_flow(
        &state.db,
        &state.registry,
        &keyring,
        &principal.default_workspace_id,
        &principal.user.id,
        &provider_id,
        requested_redirect.as_deref(),
        Some(request_id.as_str().to_owned()),
    )
    .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err) => oauth_error_response(err, &request_id),
    }
}

async fn refresh_oauth_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(provider_id): Path<String>,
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

    let Some(keyring) = state.current_keyring() else {
        return missing_master_key_response(&request_id);
    };

    match ProviderConnectionService::refresh_oauth_connection(
        &state.db,
        &state.registry,
        &keyring,
        &principal.default_workspace_id,
        &provider_id,
        Some(&principal.user.id),
        Some(request_id.as_str().to_owned()),
    )
    .await
    {
        Ok(conn) => (StatusCode::OK, Json(conn)).into_response(),
        Err(err) => oauth_error_response(err, &request_id),
    }
}

async fn oauth_callback_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
    Path(provider_id): Path<String>,
    Query(query): Query<OAuthCallbackQuery>,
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
        Permission::ManageProviders,
    )
    .await
    {
        return auth_error_response(err, &request_id);
    }

    if query.error.is_some() {
        let err = OpenError::new(
            ErrorKind::OAuth,
            "Provider rejected or cancelled OAuth authorization",
        )
        .with_code("oauth_provider_denied");
        return (StatusCode::BAD_REQUEST, Json(err.to_envelope(&request_id))).into_response();
    }

    let Some(keyring) = state.current_keyring() else {
        return missing_master_key_response(&request_id);
    };

    let raw_state = query.state.as_deref().unwrap_or_default();
    let code = query.code.as_deref().unwrap_or_default();

    match ProviderConnectionService::handle_oauth_callback(
        &state.db,
        &state.registry,
        &keyring,
        &provider_id,
        raw_state,
        code,
        &principal.default_workspace_id,
        &principal.user.id,
        Some(request_id.as_str().to_owned()),
    )
    .await
    {
        Ok((connection, models)) => (
            StatusCode::OK,
            Json(ConnectProviderResponse { connection, models }),
        )
            .into_response(),
        Err(err) => oauth_error_response(err, &request_id),
    }
}

fn missing_master_key_response(request_id: &RequestId) -> Response {
    let err = OpenError::new(
        ErrorKind::Configuration,
        "Master encryption key is not configured; run `open-gw setup` first",
    )
    .with_code("master_key_missing");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(err.to_envelope(request_id)),
    )
        .into_response()
}

fn oauth_error_response(err: OAuthError, request_id: &RequestId) -> Response {
    let (status, public) = match err {
        OAuthError::RedirectUriMismatch => (
            StatusCode::BAD_REQUEST,
            OpenError::new(
                ErrorKind::OAuth,
                "Redirect URI does not match the registered callback URI",
            )
            .with_code("oauth_redirect_mismatch"),
        ),
        OAuthError::InvalidOrReplayedState => (
            StatusCode::BAD_REQUEST,
            OpenError::new(
                ErrorKind::OAuth,
                "OAuth state is invalid, mismatched, or has already been used",
            )
            .with_code("oauth_invalid_state"),
        ),
        OAuthError::StateExpired => (
            StatusCode::BAD_REQUEST,
            OpenError::new(ErrorKind::OAuth, "OAuth state has expired")
                .with_code("oauth_state_expired"),
        ),
        OAuthError::StateOwnerMismatch => (
            StatusCode::FORBIDDEN,
            OpenError::new(
                ErrorKind::Authorization,
                "OAuth state does not belong to the authenticated session",
            )
            .with_code("oauth_state_owner_mismatch"),
        ),
        OAuthError::MissingAuthorizationCode => (
            StatusCode::BAD_REQUEST,
            OpenError::new(ErrorKind::OAuth, "Missing OAuth authorization code")
                .with_code("oauth_missing_code"),
        ),
        OAuthError::ConnectionNotFound(p) => (
            StatusCode::NOT_FOUND,
            OpenError::new(
                ErrorKind::Validation,
                format!("No active connection found for provider '{p}'"),
            )
            .with_code("provider_connection_not_found"),
        ),
        OAuthError::ConnectionInactive(status) => (
            StatusCode::CONFLICT,
            OpenError::new(
                ErrorKind::Validation,
                format!("Provider connection is not active (status: {status})"),
            )
            .with_code("provider_connection_inactive"),
        ),
        OAuthError::MissingRefreshToken => (
            StatusCode::BAD_REQUEST,
            OpenError::new(
                ErrorKind::OAuth,
                "No refresh token is available for this connection",
            )
            .with_code("oauth_missing_refresh_token"),
        ),
        OAuthError::Validation(msg) => (
            StatusCode::BAD_REQUEST,
            OpenError::new(ErrorKind::Validation, msg).with_code("invalid_request"),
        ),
        OAuthError::Provider(pe) => {
            let kind = pe.error_kind();
            let http_code =
                StatusCode::from_u16(kind.http_status_code()).unwrap_or(StatusCode::BAD_GATEWAY);
            (
                http_code,
                OpenError::new(kind, pe.to_string()).with_code(pe.code()),
            )
        }
        OAuthError::Security(_) | OAuthError::Storage(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            OpenError::new(ErrorKind::Internal, "An internal error occurred")
                .with_code("internal_error"),
        ),
    };

    (status, Json(public.to_envelope(request_id))).into_response()
}
