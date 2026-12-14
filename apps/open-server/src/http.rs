use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, Extension, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use open_config::OpenConfig;
use open_core::{
    AppMode, BINARY_NAME, ErrorKind, HealthResponse, HealthStatus, OpenError, RequestId, VERSION,
};
use open_provider::ProviderRegistry;
use open_security::KeyRing;
use open_storage::Database;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tower_http::sensitive_headers::{
    SetSensitiveRequestHeadersLayer, SetSensitiveResponseHeadersLayer,
};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};

use crate::admin_api::build_api_routes;
use crate::dashboard::build_dashboard_routes;
use crate::gateway_api::build_gateway_routes;
use crate::ops_api::build_ops_routes;
use crate::provider_api::build_provider_routes;
use crate::security_mw::{
    SecurityPolicy, SlidingWindowLimiter, method_not_allowed_handler, security_guard_middleware,
};

/// HTTP header used to propagate request identifiers.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Shared application state injected into Axum handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    pub db: Database,
    pub mode: AppMode,
    pub data_dir: PathBuf,
    pub master_key_file: PathBuf,
    pub security: SecurityPolicy,
    pub max_body_bytes: usize,
    pub request_timeout: Duration,
    pub registry: Arc<ProviderRegistry>,
    pub keyring: Arc<RwLock<Option<Arc<KeyRing>>>>,
}

impl AppState {
    #[must_use]
    pub fn from_config(db: Database, config: &OpenConfig) -> Self {
        Self::with_provider_engine(
            db,
            config,
            Arc::new(ProviderRegistry::built_in_catalog()),
            None,
        )
    }

    #[must_use]
    pub fn with_provider_engine(
        db: Database,
        config: &OpenConfig,
        registry: Arc<ProviderRegistry>,
        keyring: Option<Arc<KeyRing>>,
    ) -> Self {
        let security = SecurityPolicy {
            mode: config.mode,
            allowed_origins: config.security.allowed_origins.clone(),
            cookie_secure: config.security.effective_cookie_secure(config.mode),
            session_ttl_hours: config.security.session_ttl_hours,
            rate_limiter: SlidingWindowLimiter::new(config.security.rate_limit_rpm),
        };
        let master_key_file = config
            .security
            .resolved_master_key_file(&config.storage.data_dir);
        Self {
            db,
            mode: config.mode,
            data_dir: config.storage.data_dir.clone(),
            master_key_file,
            security,
            max_body_bytes: config.security.max_body_bytes,
            request_timeout: Duration::from_secs(config.security.request_timeout_secs),
            registry,
            keyring: Arc::new(RwLock::new(keyring)),
        }
    }

    #[must_use]
    pub fn current_keyring(&self) -> Option<Arc<KeyRing>> {
        self.keyring.read().ok().and_then(|g| g.clone())
    }

    pub fn set_keyring(&self, ring: Arc<KeyRing>) {
        if let Ok(mut g) = self.keyring.write() {
            *g = Some(ring);
        }
    }

    #[must_use]
    pub fn new(db: Database, mode: AppMode) -> Self {
        let cfg = OpenConfig {
            mode,
            ..OpenConfig::default()
        };
        Self::from_config(db, &cfg)
    }
}

/// Builds the Axum HTTP router with `/`, `/assets/*`, `/health`, `/ready`, `/admin/api/*`,
/// `/oauth/*`, `/v1/*`, request-id propagation, Host/Origin/rate-limit/security-header guards,
/// sensitive header redaction, body size limits, timeouts, and standardized JSON error envelopes.
pub fn build_router(state: AppState) -> Router {
    let sensitive_req_headers: Arc<[HeaderName]> = Arc::new([
        header::AUTHORIZATION,
        header::COOKIE,
        HeaderName::from_static("x-csrf-token"),
        HeaderName::from_static("x-api-key"),
    ]);
    let sensitive_resp_headers: Arc<[HeaderName]> = Arc::new([header::SET_COOKIE]);

    let security_policy = state.security.clone();
    let max_body_bytes = state.max_body_bytes;
    let request_timeout = state.request_timeout;

    Router::new()
        .route("/health", get(health_handler))
        .route("/ready", get(ready_handler))
        .merge(build_dashboard_routes())
        .merge(build_api_routes())
        .merge(build_ops_routes())
        .merge(build_provider_routes())
        .merge(build_gateway_routes())
        .fallback(not_found_handler)
        .method_not_allowed_fallback(method_not_allowed_handler)
        .layer(DefaultBodyLimit::max(max_body_bytes))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            request_timeout,
        ))
        .layer(middleware::from_fn_with_state(
            security_policy,
            security_guard_middleware,
        ))
        .layer(TraceLayer::new_for_http().make_span_with(|req: &Request| {
            let req_id = req
                .extensions()
                .get::<RequestId>()
                .map_or("unknown", RequestId::as_str);
            tracing::info_span!(
                "http_request",
                method = %req.method(),
                uri = %req.uri().path(),
                request_id = %req_id,
            )
        }))
        .layer(SetSensitiveRequestHeadersLayer::from_shared(
            sensitive_req_headers,
        ))
        .layer(SetSensitiveResponseHeadersLayer::from_shared(
            sensitive_resp_headers,
        ))
        // Outermost middleware: attaches RequestId BEFORE TraceLayer and security guards execute (Fixes Audit F-06).
        .layer(middleware::from_fn(request_id_middleware))
        .with_state(state)
}

async fn request_id_middleware(mut req: Request, next: Next) -> Response {
    let header_name = HeaderName::from_static(REQUEST_ID_HEADER);
    let incoming = req
        .headers()
        .get(&header_name)
        .and_then(|value| value.to_str().ok());
    let request_id = RequestId::from_untrusted_or_generate(incoming);

    req.extensions_mut().insert(request_id.clone());

    let mut response = next.run(req).await;
    if let Ok(header_value) = HeaderValue::from_str(request_id.as_str()) {
        response.headers_mut().insert(header_name, header_value);
    }
    response
}

async fn health_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
) -> Response {
    match state.db.health_check().await {
        Ok(db_health) => {
            let status = db_health.status;
            let body = HealthResponse {
                status,
                service: BINARY_NAME.to_owned(),
                version: VERSION.to_owned(),
                mode: state.mode,
                timestamp: OffsetDateTime::now_utc(),
                database: db_health,
            };
            (StatusCode::OK, Json(body)).into_response()
        }
        Err(err) => {
            error!(
                request_id = %request_id,
                error = %err,
                "Database health check failed during GET /health"
            );
            let public_err = OpenError::new(ErrorKind::Database, "Storage health check failed")
                .with_code("storage_unhealthy");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(public_err.to_envelope(&request_id)),
            )
                .into_response()
        }
    }
}

async fn ready_handler(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
) -> Response {
    match state.db.health_check().await {
        Ok(db_health) if db_health.status == HealthStatus::Ok => {
            let body = HealthResponse {
                status: HealthStatus::Ok,
                service: BINARY_NAME.to_owned(),
                version: VERSION.to_owned(),
                mode: state.mode,
                timestamp: OffsetDateTime::now_utc(),
                database: db_health,
            };
            (StatusCode::OK, Json(body)).into_response()
        }
        Ok(db_health) => {
            warn!(
                request_id = %request_id,
                journal_mode = %db_health.journal_mode,
                foreign_keys = db_health.foreign_keys,
                "Readiness probe reported degraded storage"
            );
            let public_err =
                OpenError::new(ErrorKind::Database, "Storage is not ready for traffic")
                    .with_code("storage_not_ready");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(public_err.to_envelope(&request_id)),
            )
                .into_response()
        }
        Err(err) => {
            error!(
                request_id = %request_id,
                error = %err,
                "Database health check failed during GET /ready"
            );
            let public_err =
                OpenError::new(ErrorKind::Database, "Storage is not ready for traffic")
                    .with_code("storage_not_ready");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(public_err.to_envelope(&request_id)),
            )
                .into_response()
        }
    }
}

async fn not_found_handler(Extension(request_id): Extension<RequestId>) -> Response {
    let err = OpenError::new(ErrorKind::Validation, "The requested route does not exist")
        .with_code("not_found");
    (StatusCode::NOT_FOUND, Json(err.to_envelope(&request_id))).into_response()
}

/// Runs the HTTP server on `listener` until `shutdown_signal` resolves, then drains
/// in-flight connections and closes the database pool cleanly.
pub async fn serve_with_shutdown<F>(
    listener: TcpListener,
    state: AppState,
    shutdown_timeout: Duration,
    shutdown_signal: F,
) -> Result<(), std::io::Error>
where
    F: Future<Output = ()> + Send + 'static,
{
    let db_for_shutdown = state.db.clone();
    let app = build_router(state);

    let local_addr = listener.local_addr()?;
    info!(bind = %local_addr, "OPEN HTTP server listening");

    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal)
        .await;

    info!(
        timeout_secs = shutdown_timeout.as_secs(),
        "Closing SQLite connection pool"
    );
    if tokio::time::timeout(shutdown_timeout, db_for_shutdown.close())
        .await
        .is_err()
    {
        warn!("Timed out waiting for SQLite connection pool to close cleanly");
    }

    serve_result
}

/// Resolves when the process receives `SIGINT` (Ctrl+C) or `SIGTERM` (Unix).
/// On signal handler installation failure, pends rather than triggering premature shutdown (Fixes Audit F-06).
pub async fn os_shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "Failed to install Ctrl+C signal handler");
            std::future::pending::<()>().await;
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                error!(error = %err, "Failed to install SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {
            info!("Received SIGINT (Ctrl+C); initiating graceful shutdown");
        }
        () = terminate => {
            info!("Received SIGTERM; initiating graceful shutdown");
        }
    }
}
