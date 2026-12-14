use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Extension, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use open_core::{AppMode, ErrorKind, OpenError, RequestId};

/// Runtime security policy shared with Axum middleware.
#[derive(Debug, Clone)]
pub struct SecurityPolicy {
    pub mode: AppMode,
    pub allowed_origins: Vec<String>,
    pub cookie_secure: bool,
    pub session_ttl_hours: u64,
    pub rate_limiter: SlidingWindowLimiter,
}

/// Simple bounded in-memory sliding-window rate limiter keyed by client bucket.
#[derive(Debug, Clone)]
pub struct SlidingWindowLimiter {
    max_requests: u32,
    window: Duration,
    buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
}

impl SlidingWindowLimiter {
    #[must_use]
    pub fn new(max_requests_per_minute: u32) -> Self {
        Self {
            max_requests: max_requests_per_minute.max(1),
            window: Duration::from_secs(60),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns `true` if the request is allowed, `false` if rate limit is exceeded.
    #[must_use]
    pub fn check_and_record(&self, key: &str) -> bool {
        let now = Instant::now();
        let cutoff = now.checked_sub(self.window).unwrap_or(now);

        let Ok(mut guard) = self.buckets.lock() else {
            return true;
        };

        // Bound memory growth under high-cardinality keys.
        if guard.len() > 10_000 {
            guard.retain(|_, q| {
                while q.front().is_some_and(|&ts| ts < cutoff) {
                    q.pop_front();
                }
                !q.is_empty()
            });
        }

        let queue = guard.entry(key.to_owned()).or_default();
        while queue.front().is_some_and(|&ts| ts < cutoff) {
            queue.pop_front();
        }

        if queue.len() >= usize::try_from(self.max_requests).unwrap_or(usize::MAX) {
            return false;
        }
        queue.push_back(now);
        true
    }
}

/// Enforces Local Mode `Host` allowlist (DNS rebinding mitigation, PRD Section 7.4),
/// `Origin` validation for state-changing requests (PRD Section 7.4 & 7.6),
/// sliding-window rate limiting on `/admin/api/*` and `/v1/*`, and baseline security headers.
pub async fn security_guard_middleware(
    State(policy): State<SecurityPolicy>,
    req: Request,
    next: Next,
) -> Response {
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .cloned()
        .unwrap_or_else(RequestId::generate);

    // 1. Local Mode Host header allowlist (blocks DNS rebinding attacks).
    if policy.mode == AppMode::Local {
        let host = req
            .headers()
            .get(axum::http::header::HOST)
            .and_then(|v| v.to_str().ok());
        if !host.is_some_and(is_loopback_host) {
            let err = OpenError::new(
                ErrorKind::Authorization,
                "Host header is not permitted in Local Mode",
            )
            .with_code("invalid_host");
            return attach_security_headers(
                (StatusCode::FORBIDDEN, Json(err.to_envelope(&request_id))).into_response(),
            );
        }
    }

    // 2. Origin header validation for state-changing HTTP methods.
    let is_state_changing = matches!(
        *req.method(),
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    if is_state_changing
        && let Some(origin_val) = req
            .headers()
            .get(axum::http::header::ORIGIN)
            .and_then(|v| v.to_str().ok())
    {
        let origin_allowed = match policy.mode {
            AppMode::Local => is_loopback_origin(origin_val),
            AppMode::Server => {
                let normalized = origin_val.trim().trim_end_matches('/');
                policy
                    .allowed_origins
                    .iter()
                    .any(|allowed| allowed == normalized)
            }
        };
        if !origin_allowed {
            let err = OpenError::new(
                ErrorKind::Authorization,
                "Origin header is not permitted for state-changing requests",
            )
            .with_code("invalid_origin");
            return attach_security_headers(
                (StatusCode::FORBIDDEN, Json(err.to_envelope(&request_id))).into_response(),
            );
        }
    }

    // 3. Rate limiting on API / admin routes (health & ready probes remain unthrottled).
    let path = req.uri().path();
    if path.starts_with("/admin/api/") || path.starts_with("/v1/") {
        let bucket_key = extract_rate_limit_key(&req);
        if !policy.rate_limiter.check_and_record(&bucket_key) {
            let err = OpenError::new(
                ErrorKind::ProviderRateLimit,
                "Rate limit exceeded; retry shortly",
            )
            .with_code("rate_limit_exceeded");
            return attach_security_headers(
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(err.to_envelope(&request_id)),
                )
                    .into_response(),
            );
        }
    }

    let response = next.run(req).await;
    attach_security_headers(response)
}

/// Adds baseline HTTP security headers to every response.
pub fn attach_security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    let is_sse = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("text/event-stream"));
    headers.insert(
        HeaderName::from_static("cache-control"),
        if is_sse {
            HeaderValue::from_static("no-cache, no-store")
        } else {
            HeaderValue::from_static("no-store")
        },
    );
    response
}

/// Validates that a `Host` header targets `localhost`, `127.0.0.1`, or `[::1]` (with optional `:port`).
#[must_use]
pub fn is_loopback_host(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }

    // IPv6 literal `[::1]` or `[::1]:port`
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty() || is_valid_port_suffix(rest);
    }

    // IPv4 or localhost with optional `:port`
    match trimmed.split_once(':') {
        Some((host, port)) => {
            (host == "localhost" || host == "127.0.0.1") && is_valid_port_number(port)
        }
        None => trimmed == "localhost" || trimmed == "127.0.0.1",
    }
}

/// Validates that an `Origin` header is an `http://` or `https://` loopback origin.
#[must_use]
pub fn is_loopback_origin(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('/');
    let host_part = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"));
    let Some(host_part) = host_part else {
        return false;
    };
    if host_part.contains('/') || host_part.contains('@') {
        return false;
    }
    is_loopback_host(host_part)
}

fn is_valid_port_suffix(suffix: &str) -> bool {
    suffix.strip_prefix(':').is_some_and(is_valid_port_number)
}

fn is_valid_port_number(port: &str) -> bool {
    !port.is_empty() && port.parse::<u16>().is_ok()
}

fn extract_rate_limit_key(req: &Request) -> String {
    if let Some(auth) = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        && let Ok(parsed) = open_security::parse_api_key(auth)
    {
        return format!("key:{}", parsed.lookup_id);
    }

    if let Some(forwarded) = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("ip:{forwarded}");
    }

    "client:local".to_owned()
}

/// Helper handler for `405 Method Not Allowed` returning a standardized JSON `ErrorEnvelope` (Fixes Audit F-06).
pub async fn method_not_allowed_handler(Extension(request_id): Extension<RequestId>) -> Response {
    let err = OpenError::new(
        ErrorKind::Validation,
        "HTTP method is not allowed for this route",
    )
    .with_code("method_not_allowed");
    (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(err.to_envelope(&request_id)),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_loopback_hosts_strictly() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("localhost:8080"));
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.0.0.1:8080"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("[::1]:8080"));

        assert!(!is_loopback_host("evil.attacker.example"));
        assert!(!is_loopback_host("localhost.evil.com"));
        assert!(!is_loopback_host("127.0.0.1.evil.com"));
        assert!(!is_loopback_host("0.0.0.0:8080"));
        assert!(!is_loopback_host("127.0.0.1:99999"));
        assert!(!is_loopback_host(""));
    }

    #[test]
    fn validates_loopback_origins_strictly() {
        assert!(is_loopback_origin("http://localhost:8080"));
        assert!(is_loopback_origin("http://127.0.0.1:3000"));
        assert!(is_loopback_origin("https://[::1]:8443"));

        assert!(!is_loopback_origin("https://evil.example"));
        assert!(!is_loopback_origin("http://localhost@evil.example"));
        assert!(!is_loopback_origin("http://localhost:8080/path"));
        assert!(!is_loopback_origin("null"));
    }

    #[test]
    fn rate_limiter_blocks_after_threshold() {
        let limiter = SlidingWindowLimiter::new(2);
        assert!(limiter.check_and_record("bucket-1"));
        assert!(limiter.check_and_record("bucket-1"));
        assert!(!limiter.check_and_record("bucket-1"));
        assert!(limiter.check_and_record("bucket-2"));
    }
}
