use axum::Router;
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;

use crate::http::AppState;

const INDEX_HTML: &str = include_str!("../../../dashboard/assets/index.html");
const APP_CSS: &str = include_str!("../../../dashboard/assets/app.css");
const APP_JS: &str = include_str!("../../../dashboard/assets/app.js");

const DASHBOARD_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// Mounts the embedded single-binary OPEN Dashboard UI (`/`, `/setup`, `/assets/*`)
/// with strict Content-Security-Policy headers and zero external asset dependencies.
pub fn build_dashboard_routes() -> Router<AppState> {
    Router::new()
        .route("/", get(index_handler))
        .route("/setup", get(index_handler))
        .route("/assets/app.css", get(css_handler))
        .route("/assets/app.js", get(js_handler))
}

async fn index_handler() -> Response {
    asset_response("text/html; charset=utf-8", INDEX_HTML, true)
}

async fn css_handler() -> Response {
    asset_response("text/css; charset=utf-8", APP_CSS, false)
}

async fn js_handler() -> Response {
    asset_response("application/javascript; charset=utf-8", APP_JS, false)
}

fn asset_response(content_type: &'static str, body: &'static str, with_csp: bool) -> Response {
    let mut resp = (StatusCode::OK, [(header::CONTENT_TYPE, content_type)], body).into_response();

    if with_csp {
        resp.headers_mut().insert(
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static(DASHBOARD_CSP),
        );
    }
    resp
}
