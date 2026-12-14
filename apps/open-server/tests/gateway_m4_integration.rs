use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use open_auth::AuthService;
use open_config::{OpenConfig, SecurityConfig, StorageConfig};
use open_core::AppMode;
use open_identity::{IdentityService, SetupRequest};
use open_mock_providers::{MockProvider, MockScenario};
use open_oauth::ProviderConnectionService;
use open_provider::ProviderRegistry;
use open_security::{KeyRing, MasterKey, MasterKeySource, SecretString};
use open_server::http::{AppState, REQUEST_ID_HEADER, build_router};
use open_storage::Database;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

struct GatewayTestEnv {
    _tmp: TempDir,
    db: Database,
    router: axum::Router,
    registry: Arc<ProviderRegistry>,
    keyring: Arc<KeyRing>,
    workspace_id: String,
    project_id: String,
    admin_user_id: String,
    api_key: String,
}

async fn setup_gateway_env(
    mocks: &[(&str, MockScenario)],
    rate_limit_rpm: u32,
) -> Option<GatewayTestEnv> {
    let tmp = TempDir::new().ok()?;
    let cfg = OpenConfig {
        mode: AppMode::Local,
        storage: StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            database_path: None,
            max_connections: 4,
            busy_timeout_ms: 5_000,
        },
        security: SecurityConfig {
            rate_limit_rpm,
            ..SecurityConfig::default()
        },
        ..OpenConfig::default()
    };

    let db = Database::connect_and_migrate(&cfg.storage).await.ok()?;
    let key = MasterKey::generate("v1").ok()?;
    let keyring = Arc::new(KeyRing::from_single(key, MasterKeySource::InMemory));
    let setup = IdentityService::bootstrap_setup(
        &db,
        &keyring,
        SetupRequest {
            username: "admin".to_owned(),
            email: Some("admin@open.local".to_owned()),
            workspace_name: "Gateway Workspace".to_owned(),
            project_name: "Project Alpha".to_owned(),
        },
        "strong-gateway-m4-password",
    )
    .await
    .ok()?;

    let mut reg = ProviderRegistry::built_in_catalog();
    for (id, scenario) in mocks {
        reg.register_adapter(Arc::new(MockProvider::new(id, *scenario)))
            .ok()?;
    }
    let registry = Arc::new(reg);
    ProviderConnectionService::sync_catalog(&db, &registry)
        .await
        .ok()?;

    let created_key = AuthService::create_api_key(
        &db,
        &setup.workspace.id,
        &setup.project.id,
        Some(setup.admin_user_id.as_str()),
        "default-gateway-key",
        &[],
        None,
        None,
        None,
    )
    .await
    .ok()?;

    let router = build_router(AppState::with_provider_engine(
        db.clone(),
        &cfg,
        Arc::clone(&registry),
        Some(Arc::clone(&keyring)),
    ));

    Some(GatewayTestEnv {
        _tmp: tmp,
        db,
        router,
        registry,
        keyring,
        workspace_id: setup.workspace.id,
        project_id: setup.project.id,
        admin_user_id: setup.admin_user_id.as_str().to_owned(),
        api_key: created_key.plaintext_key.expose_secret().to_owned(),
    })
}

async fn connect_mock(env: &GatewayTestEnv, provider_id: &str) -> bool {
    let secret = SecretString::new(format!("byo-secret-for-{provider_id}"));
    ProviderConnectionService::connect_byo_api_key(
        &env.db,
        &env.registry,
        &env.keyring,
        &env.workspace_id,
        Some(&env.admin_user_id),
        provider_id,
        Some(provider_id),
        &secret,
        None,
    )
    .await
    .is_ok()
}

async fn send_json(
    router: &axum::Router,
    method: Method,
    uri: &str,
    bearer: Option<&str>,
    extra_cookie: Option<&str>,
    body: Option<Value>,
) -> Option<(StatusCode, axum::http::HeaderMap, String)> {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8080")
        .header(REQUEST_ID_HEADER, "req-m4-test");

    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(cookie) = extra_cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let req_body = if let Some(val) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(val.to_string())
    } else {
        Body::empty()
    };

    let req = builder.body(req_body).ok()?;
    let Ok(resp) = router.clone().oneshot(req).await;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.ok()?.to_bytes();
    let text = String::from_utf8(bytes.to_vec()).ok()?;
    Some((status, headers, text))
}

#[tokio::test]
async fn models_endpoint_lists_only_connected_enabled_models_and_enforces_api_key_auth() {
    let env = setup_gateway_env(&[("mock_alpha", MockScenario::Success)], 120).await;
    assert!(env.is_some());
    let Some(env) = env else {
        return;
    };

    // 1. Missing API key -> 401
    let r = send_json(&env.router, Method::GET, "/v1/models", None, None, None).await;
    assert!(r.is_some());
    if let Some((status, _, body)) = r {
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(body.contains("\"code\":\"missing_api_key\""));
    }

    // 2. Dashboard session cookie alone MUST NOT authenticate /v1/models
    let login = send_json(
        &env.router,
        Method::POST,
        "/admin/api/auth/login",
        None,
        None,
        Some(json!({"username": "admin", "password": "strong-gateway-m4-password"})),
    )
    .await;
    assert!(login.is_some());
    if let Some((status, headers, _)) = login {
        assert_eq!(status, StatusCode::OK);
        let cookie = headers
            .get(header::SET_COOKIE)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next());
        assert!(cookie.is_some());
        if let Some(cookie_pair) = cookie {
            let cookie_resp = send_json(
                &env.router,
                Method::GET,
                "/v1/models",
                None,
                Some(cookie_pair),
                None,
            )
            .await;
            assert!(cookie_resp.is_some());
            if let Some((st, _, _)) = cookie_resp {
                assert_eq!(st, StatusCode::UNAUTHORIZED);
            }
        }
    }

    // 3. API key lacking `models:read` scope -> 403
    let chat_only = AuthService::create_api_key(
        &env.db,
        &env.workspace_id,
        &env.project_id,
        Some(&env.admin_user_id),
        "chat-only",
        &["gateway:chat".to_owned()],
        None,
        None,
        None,
    )
    .await;
    assert!(chat_only.is_ok());
    if let Ok(k) = chat_only {
        let resp = send_json(
            &env.router,
            Method::GET,
            "/v1/models",
            Some(k.plaintext_key.expose_secret()),
            None,
            None,
        )
        .await;
        assert!(resp.is_some());
        if let Some((st, _, body)) = resp {
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert!(body.contains("models:read"));
        }
    }

    // 4. Before any provider is connected, /v1/models returns empty list (never unverified catalog!)
    let empty_resp = send_json(
        &env.router,
        Method::GET,
        "/v1/models",
        Some(&env.api_key),
        None,
        None,
    )
    .await;
    assert!(empty_resp.is_some());
    if let Some((st, _, body)) = empty_resp {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["object"], "list");
        assert_eq!(val["data"].as_array().map(Vec::len), Some(0));
    }

    // 5. Connect mock_alpha -> /v1/models exposes open-auto + mock_alpha models
    assert!(connect_mock(&env, "mock_alpha").await);
    let connected_resp = send_json(
        &env.router,
        Method::GET,
        "/v1/models",
        Some(&env.api_key),
        None,
        None,
    )
    .await;
    assert!(connected_resp.is_some());
    if let Some((st, _, body)) = connected_resp {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        let ids: Vec<&str> = val["data"]
            .as_array()
            .map(|arr| arr.iter().filter_map(|m| m["id"].as_str()).collect())
            .unwrap_or_default();
        assert!(ids.contains(&"open-auto"));
        assert!(ids.contains(&"mock_alpha/mock_alpha-text"));
        assert!(ids.contains(&"mock_alpha/mock_alpha-vision"));
        assert_eq!(ids.len(), 3);
    }

    // 6. Disconnect mock_alpha -> models immediately disappear
    let disc = ProviderConnectionService::disconnect_provider(
        &env.db,
        &env.registry,
        &env.keyring,
        &env.workspace_id,
        "mock_alpha",
        Some(&env.admin_user_id),
        None,
    )
    .await;
    assert!(disc.is_ok());

    let after_disc = send_json(
        &env.router,
        Method::GET,
        "/v1/models",
        Some(&env.api_key),
        None,
        None,
    )
    .await;
    assert!(after_disc.is_some());
    if let Some((st, _, body)) = after_disc {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["data"].as_array().map(Vec::len), Some(0));
    }

    env.db.close().await;
}

#[tokio::test]
async fn chat_completions_non_streaming_success_capability_and_error_normalization() {
    let env = setup_gateway_env(
        &[
            ("mock_ok", MockScenario::Success),
            ("mock_rl", MockScenario::RateLimit),
            ("mock_safety", MockScenario::SafetyRefusal),
            ("mock_timeout", MockScenario::Timeout),
            ("mock_unavail", MockScenario::Unavailable),
        ],
        120,
    )
    .await;
    assert!(env.is_some());
    let Some(env) = env else {
        return;
    };

    for id in [
        "mock_ok",
        "mock_rl",
        "mock_safety",
        "mock_timeout",
        "mock_unavail",
    ] {
        assert!(connect_mock(&env, id).await);
    }

    // 1. Explicit provider/model non-streaming completion
    let ok_resp = send_json(
        &env.router,
        Method::POST,
        "/v1/chat/completions",
        Some(&env.api_key),
        None,
        Some(json!({
            "model": "mock_ok/mock_ok-text",
            "messages": [{"role": "user", "content": "Hello gateway"}]
        })),
    )
    .await;
    assert!(ok_resp.is_some());
    if let Some((st, headers, body)) = ok_resp {
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            headers.get(REQUEST_ID_HEADER).and_then(|v| v.to_str().ok()),
            Some("req-m4-test")
        );
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["object"], "chat.completion");
        assert_eq!(val["model"], "mock_ok/mock_ok-text");
        assert_eq!(val["choices"][0]["message"]["role"], "assistant");
        assert_eq!(
            val["choices"][0]["message"]["content"],
            "mock-response:mock_ok:mock_ok-text:msgs=1"
        );
        assert_eq!(val["usage"]["total_tokens"], 16);
        assert_eq!(val["open"]["usage_status"], "reported");
    }

    // 2. open-auto alias resolution (deterministic alphabetically first: mock_ok)
    let auto_resp = send_json(
        &env.router,
        Method::POST,
        "/v1/chat/completions",
        Some(&env.api_key),
        None,
        Some(json!({
            "model": "open-auto",
            "messages": [{"role": "user", "content": "Auto route me"}]
        })),
    )
    .await;
    assert!(auto_resp.is_some());
    if let Some((st, _, body)) = auto_resp {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["open"]["provider_id"], "mock_ok");
    }

    // 3. Capability rejection: image sent to text-only model -> 422 provider_capability_unsupported
    let cap_fail = send_json(
        &env.router,
        Method::POST,
        "/v1/chat/completions",
        Some(&env.api_key),
        None,
        Some(json!({
            "model": "mock_ok/mock_ok-text",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "What is this?"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}
                ]
            }]
        })),
    )
    .await;
    assert!(cap_fail.is_some());
    if let Some((st, _, body)) = cap_fail {
        assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["error"]["code"], "provider_capability_unsupported");
        assert_eq!(val["error"]["request_id"], "req-m4-test");
    }

    // 4. Same image succeeds on vision-capable model
    let cap_ok = send_json(
        &env.router,
        Method::POST,
        "/v1/chat/completions",
        Some(&env.api_key),
        None,
        Some(json!({
            "model": "mock_ok/mock_ok-vision",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "What is this?"},
                    {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}}
                ]
            }]
        })),
    )
    .await;
    assert!(cap_ok.is_some());
    if let Some((st, _, _)) = cap_ok {
        assert_eq!(st, StatusCode::OK);
    }

    // 5. Normalized provider errors across mock scenarios
    let cases = [
        (
            "mock_rl/mock_rl-text",
            StatusCode::TOO_MANY_REQUESTS,
            "provider_rate_limited",
        ),
        (
            "mock_safety/mock_safety-text",
            StatusCode::BAD_REQUEST,
            "provider_safety_refusal",
        ),
        (
            "mock_timeout/mock_timeout-text",
            StatusCode::GATEWAY_TIMEOUT,
            "provider_timeout",
        ),
        (
            "mock_unavail/mock_unavail-text",
            StatusCode::SERVICE_UNAVAILABLE,
            "provider_unavailable",
        ),
    ];
    for (model, expected_status, expected_code) in cases {
        let resp = send_json(
            &env.router,
            Method::POST,
            "/v1/chat/completions",
            Some(&env.api_key),
            None,
            Some(json!({
                "model": model,
                "messages": [{"role": "user", "content": "trigger error"}]
            })),
        )
        .await;
        assert!(resp.is_some());
        if let Some((st, _, body)) = resp {
            assert_eq!(st, expected_status, "unexpected status for {model}: {body}");
            let val: Value = serde_json::from_str(&body).unwrap_or_default();
            assert_eq!(val["error"]["code"], expected_code);
        }
    }

    // 6. Malformed JSON returns standardized JSON ErrorEnvelope
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/chat/completions")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::AUTHORIZATION, format!("Bearer {}", env.api_key))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{invalid-json"))
        .ok();
    assert!(bad_req.is_some());
    if let Some(req) = bad_req {
        let Ok(resp) = env.router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = resp.into_body().collect().await.map(|c| c.to_bytes());
        assert!(bytes.is_ok());
        if let Ok(b) = bytes {
            let val: Value = serde_json::from_slice(&b).unwrap_or_default();
            assert_eq!(val["error"]["code"], "invalid_json");
        }
    }

    env.db.close().await;
}

#[tokio::test]
async fn chat_completions_sse_streaming_success_pre_error_and_mid_stream_interruption() {
    let env = setup_gateway_env(
        &[
            ("mock_stream_ok", MockScenario::StreamSuccess),
            ("mock_stream_err", MockScenario::StreamInterrupted),
            ("mock_pre_err", MockScenario::RateLimit),
        ],
        120,
    )
    .await;
    assert!(env.is_some());
    let Some(env) = env else {
        return;
    };

    for id in ["mock_stream_ok", "mock_stream_err", "mock_pre_err"] {
        assert!(connect_mock(&env, id).await);
    }

    // 1. Pre-first-byte error on stream: true MUST return HTTP 429 JSON ErrorEnvelope (not 200 SSE)
    let pre_err = send_json(
        &env.router,
        Method::POST,
        "/v1/chat/completions",
        Some(&env.api_key),
        None,
        Some(json!({
            "model": "mock_pre_err/mock_pre_err-text",
            "stream": true,
            "messages": [{"role": "user", "content": "fail before first byte"}]
        })),
    )
    .await;
    assert!(pre_err.is_some());
    if let Some((st, headers, body)) = pre_err {
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        let ct = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("application/json"));
        assert!(body.contains("\"code\":\"provider_rate_limited\""));
    }

    // 2. Successful SSE stream emits OpenAI chat.completion.chunk frames + [DONE]
    let ok_sse = send_json(
        &env.router,
        Method::POST,
        "/v1/chat/completions",
        Some(&env.api_key),
        None,
        Some(json!({
            "model": "mock_stream_ok/mock_stream_ok-text",
            "stream": true,
            "messages": [{"role": "user", "content": "stream hello"}]
        })),
    )
    .await;
    assert!(ok_sse.is_some());
    if let Some((st, headers, body)) = ok_sse {
        assert_eq!(st, StatusCode::OK);
        let ct = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/event-stream"), "got content-type {ct}");
        assert_eq!(
            headers
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-cache, no-store")
        );
        assert!(body.contains("\"object\":\"chat.completion.chunk\""));
        assert!(body.contains("\"role\":\"assistant\""));
        assert!(body.contains("hello "));
        assert!(body.contains("from mock_stream_ok"));
        assert!(body.contains("data: [DONE]"));
    }

    // 3. Mid-stream interruption emits partial chunk, then `event: error`, NEVER `[DONE]`
    let err_sse = send_json(
        &env.router,
        Method::POST,
        "/v1/chat/completions",
        Some(&env.api_key),
        None,
        Some(json!({
            "model": "mock_stream_err/mock_stream_err-text",
            "stream": true,
            "messages": [{"role": "user", "content": "interrupt me"}]
        })),
    )
    .await;
    assert!(err_sse.is_some());
    if let Some((st, headers, body)) = err_sse {
        assert_eq!(st, StatusCode::OK);
        let ct = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/event-stream"));
        assert!(body.contains("partial-before-drop "));
        assert!(body.contains("event: error"));
        assert!(body.contains("\"code\":\"stream_interrupted\""));
        assert!(
            !body.contains("[DONE]"),
            "interrupted SSE stream must NEVER emit [DONE]"
        );
    }

    // 4. Verify request logs accurately record 1 succeeded stream + 2 failed requests
    let reqs = send_json(
        &env.router,
        Method::GET,
        "/v1/usage/requests?limit=10",
        Some(&env.api_key),
        None,
        None,
    )
    .await;
    assert!(reqs.is_some());
    if let Some((st, _, body)) = reqs {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        let list = val["requests"].as_array();
        assert_eq!(list.map(Vec::len), Some(3));
        assert!(body.contains("\"status\":\"succeeded\""));
        assert!(body.contains("\"error_code\":\"stream_interrupted\""));
    }

    env.db.close().await;
}

#[tokio::test]
async fn usage_endpoints_enforce_project_isolation_scopes_and_gateway_rate_limit() {
    let env = setup_gateway_env(&[("mock_iso", MockScenario::Success)], 4).await;
    assert!(env.is_some());
    let Some(env) = env else {
        return;
    };
    assert!(connect_mock(&env, "mock_iso").await);

    // Create a second project inside the same workspace with its own API key.
    let proj_b =
        IdentityService::create_project(&env.db, &env.workspace_id, "proj-beta", "Project Beta")
            .await;
    assert!(proj_b.is_ok());
    let Ok(proj_b) = proj_b else {
        return;
    };

    let key_b = AuthService::create_api_key(
        &env.db,
        &env.workspace_id,
        &proj_b.id,
        Some(&env.admin_user_id),
        "proj-b-key",
        &[],
        None,
        None,
        None,
    )
    .await;
    assert!(key_b.is_ok());
    let Ok(key_b) = key_b else {
        return;
    };
    let token_b = key_b.plaintext_key.expose_secret().to_owned();

    // Send 1 completion on Project Alpha.
    let r_a = send_json(
        &env.router,
        Method::POST,
        "/v1/chat/completions",
        Some(&env.api_key),
        None,
        Some(json!({
            "model": "mock_iso/mock_iso-text",
            "messages": [{"role": "user", "content": "secret prompt A"}]
        })),
    )
    .await;
    assert!(r_a.is_some());
    if let Some((st, _, _)) = r_a {
        assert_eq!(st, StatusCode::OK);
    }

    // Project Alpha usage sees 1 request and 16 tokens; prompt content is NOT in request log.
    let usage_a = send_json(
        &env.router,
        Method::GET,
        "/v1/usage",
        Some(&env.api_key),
        None,
        None,
    )
    .await;
    assert!(usage_a.is_some());
    if let Some((st, _, body)) = usage_a {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["project_id"], env.project_id);
        assert_eq!(val["summary"]["total_requests"], 1);
        assert_eq!(val["summary"]["total_tokens"], 16);
    }

    let reqs_a = send_json(
        &env.router,
        Method::GET,
        "/v1/usage/requests",
        Some(&env.api_key),
        None,
        None,
    )
    .await;
    assert!(reqs_a.is_some());
    if let Some((st, _, body)) = reqs_a {
        assert_eq!(st, StatusCode::OK);
        assert!(
            !body.contains("secret prompt A"),
            "prompt body must NEVER be logged"
        );
    }

    // Project Beta MUST NOT see Project Alpha's usage or request logs!
    let usage_b = send_json(
        &env.router,
        Method::GET,
        "/v1/usage",
        Some(&token_b),
        None,
        None,
    )
    .await;
    assert!(usage_b.is_some());
    if let Some((st, _, body)) = usage_b {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["project_id"], proj_b.id);
        assert_eq!(val["summary"]["total_requests"], 0);
        assert!(val["summary"]["total_tokens"].is_null());
    }

    let by_provider_b = send_json(
        &env.router,
        Method::GET,
        "/v1/usage/providers",
        Some(&token_b),
        None,
        None,
    )
    .await;
    assert!(by_provider_b.is_some());
    if let Some((st, _, body)) = by_provider_b {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["items"].as_array().map(Vec::len), Some(0));
    }

    let by_model_a = send_json(
        &env.router,
        Method::GET,
        "/v1/usage/models",
        Some(&env.api_key),
        None,
        None,
    )
    .await;
    assert!(by_model_a.is_some());
    if let Some((st, _, body)) = by_model_a {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["items"].as_array().map(Vec::len), Some(1));
        assert_eq!(val["items"][0]["key"], "mock_iso-text");
        assert_eq!(val["items"][0]["total_tokens"], 16);
    }

    // API key lacking `usage:read` scope must get 403 on `/v1/usage`.
    let no_usage_key = AuthService::create_api_key(
        &env.db,
        &env.workspace_id,
        &env.project_id,
        Some(&env.admin_user_id),
        "no-usage-scope",
        &["gateway:chat".to_owned()],
        None,
        None,
        None,
    )
    .await;
    assert!(no_usage_key.is_ok());
    if let Ok(k) = no_usage_key {
        let forbidden = send_json(
            &env.router,
            Method::GET,
            "/v1/usage",
            Some(k.plaintext_key.expose_secret()),
            None,
            None,
        )
        .await;
        assert!(forbidden.is_some());
        if let Some((st, _, body)) = forbidden {
            assert_eq!(st, StatusCode::FORBIDDEN);
            assert!(body.contains("usage:read"));
        }
    }

    // Rate limit (configured at 4 RPM): Project Alpha already made 4 `/v1/*` requests above!
    // The 5th request using Project Alpha's API key must return 429 rate_limit_exceeded.
    let limited = send_json(
        &env.router,
        Method::POST,
        "/v1/chat/completions",
        Some(&env.api_key),
        None,
        Some(json!({
            "model": "mock_iso/mock_iso-text",
            "messages": [{"role": "user", "content": "over limit"}]
        })),
    )
    .await;
    assert!(limited.is_some());
    if let Some((st, _, body)) = limited {
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        assert!(body.contains("\"code\":\"rate_limit_exceeded\""));
    }

    env.db.close().await;
}
