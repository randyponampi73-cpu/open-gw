use std::future::Future;
use std::time::Duration;

use axum::extract::{Extension, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use open_core::{
    AppMode, BINARY_NAME, ErrorKind, HealthResponse, HealthStatus, OpenError, RequestId, VERSION,
};
use open_storage::Database;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};

/// HTTP header used to propagate request identifiers.
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Shared application state injected into Axum handlers.
#[derive(Debug, Clone)]
pub struct AppState {
    pub db: Database,
    pub mode: AppMode,
}

impl AppState {
    #[must_use]
    pub fn new(db: Database, mode: AppMode) -> Self {
        Self { db, mode }
    }
}

/// Builds the M1 Axum HTTP router with `/health`, `/ready`, request-id propagation,
/// structured tracing, and standardized JSON error envelopes.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health_handler))
        .route("/ready", get(ready_handler))
        .fallback(not_found_handler)
        .layer(middleware::from_fn(request_id_middleware))
        .layer(TraceLayer::new_for_http())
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
pub async fn os_shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "Failed to install Ctrl+C signal handler");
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
