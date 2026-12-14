use std::process::Command;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use open_config::{OpenConfig, StorageConfig};
use open_core::AppMode;
use open_identity::{IdentityService, SetupRequest};
use open_mock_providers::{MockProvider, MockScenario};
use open_oauth::ProviderConnectionService;
use open_provider::ProviderRegistry;
use open_security::{KeyRing, MasterKey, MasterKeySource, hash_password};
use open_server::admin_api::CSRF_HEADER_NAME;
use open_server::http::{AppState, build_router};
use open_storage::{Database, NewWorkspaceUser};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;
use url::Url;

async fn setup_provider_app()
-> Option<(TempDir, Database, axum::Router, open_identity::SetupResult)> {
    let tmp = TempDir::new().ok()?;
    let cfg = OpenConfig {
        mode: AppMode::Local,
        storage: StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            database_path: None,
            max_connections: 4,
            busy_timeout_ms: 5_000,
        },
        ..OpenConfig::default()
    };

    let db = Database::connect_and_migrate(&cfg.storage).await.ok()?;
    let key = MasterKey::generate("v1").ok()?;
    let ring = Arc::new(KeyRing::from_single(key, MasterKeySource::InMemory));
    let setup = IdentityService::bootstrap_setup(
        &db,
        &ring,
        SetupRequest {
            username: "admin".to_owned(),
            email: Some("admin@open.local".to_owned()),
            workspace_name: "Default Workspace".to_owned(),
            project_name: "Default Project".to_owned(),
        },
        "very-strong-admin-password-m3",
    )
    .await
    .ok()?;

    let mut reg = ProviderRegistry::built_in_catalog();
    reg.register_adapter(Arc::new(MockProvider::new(
        "mock_alpha",
        MockScenario::Success,
    )))
    .ok()?;
    let registry = Arc::new(reg);
    ProviderConnectionService::sync_catalog(&db, &registry)
        .await
        .ok()?;

    let router = build_router(AppState::with_provider_engine(
        db.clone(),
        &cfg,
        registry,
        Some(ring),
    ));
    Some((tmp, db, router, setup))
}

async fn login_user(
    router: &axum::Router,
    username: &str,
    password: &str,
) -> Option<(String, String)> {
    let req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/login")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "username": username, "password": password }).to_string(),
        ))
        .ok()?;
    let Ok(resp) = router.clone().oneshot(req).await;
    if resp.status() != StatusCode::OK {
        return None;
    }
    let cookie = resp
        .headers()
        .get(header::SET_COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .next()?
        .trim()
        .to_owned();
    let bytes = resp.into_body().collect().await.ok()?.to_bytes();
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let csrf = val.get("csrf_token")?.as_str()?.to_owned();
    Some((cookie, csrf))
}

#[tokio::test]
async fn admin_provider_byo_key_lifecycle_models_and_secret_redaction() {
    let env = setup_provider_app().await;
    assert!(env.is_some());
    let Some((_tmp, db, router, _setup)) = env else {
        return;
    };

    let auth = login_user(&router, "admin", "very-strong-admin-password-m3").await;
    assert!(auth.is_some());
    let Some((cookie, csrf)) = auth else {
        return;
    };

    // 1. Catalog lists built-in unverified providers as unsupported and mock_alpha as not_connected.
    let list_req = Request::builder()
        .uri("/admin/api/providers")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .body(Body::empty());
    assert!(list_req.is_ok());
    if let Ok(req) = list_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp
            .into_body()
            .collect()
            .await
            .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned());
        assert!(text.is_ok());
        if let Ok(text) = text {
            assert!(text.contains("\"id\":\"openai\""));
            assert!(text.contains("\"connection_status\":\"unsupported\""));
            assert!(text.contains("\"id\":\"mock_alpha\""));
            assert!(text.contains("\"connection_status\":\"not_connected\""));
        }
    }

    // 2. Attempting to connect an unverified built-in provider MUST fail cleanly.
    let unverified_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/providers/openai/connect")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "api_key": "sk-never-accepted-unverified" }).to_string(),
        ));
    assert!(unverified_req.is_ok());
    if let Ok(req) = unverified_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    // 3. Connect verified mock_alpha with BYO key -> secret NEVER returned in response!
    let secret_key = "byo-super-secret-provider-key-999";
    let connect_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/providers/mock_alpha/connect")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({ "api_key": secret_key }).to_string()));
    assert!(connect_req.is_ok());
    if let Ok(req) = connect_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp
            .into_body()
            .collect()
            .await
            .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned());
        assert!(text.is_ok());
        if let Ok(text) = text {
            assert!(text.contains("\"status\":\"connected\""));
            assert!(text.contains("mock_alpha-text"));
            assert!(text.contains("mock_alpha-vision"));
            assert!(!text.contains(secret_key));
            assert!(!text.contains("encrypted_secret"));
        }
    }

    // 4. Test connection endpoint succeeds without leaking credentials.
    let test_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/providers/mock_alpha/test")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .body(Body::empty());
    assert!(test_req.is_ok());
    if let Ok(req) = test_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp
            .into_body()
            .collect()
            .await
            .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned());
        assert!(text.is_ok());
        if let Ok(text) = text {
            assert!(text.contains("\"ok\":true"));
            assert!(!text.contains(secret_key));
        }
    }

    // 5. List discovered models & capabilities.
    let models_req = Request::builder()
        .uri("/admin/api/providers/mock_alpha/models")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .body(Body::empty());
    assert!(models_req.is_ok());
    if let Ok(req) = models_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp
            .into_body()
            .collect()
            .await
            .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned());
        assert!(text.is_ok());
        if let Ok(text) = text {
            assert!(text.contains("mock_alpha-vision"));
        }
    }

    // 6. Unauthorized Member user CANNOT disconnect provider (403 Forbidden).
    let member_hash = hash_password("member-password-no-disconnect");
    assert!(member_hash.is_ok());
    if let Ok(mh) = member_hash {
        let default_ws = db.find_default_workspace().await.ok().flatten();
        assert!(default_ws.is_some());
        if let Some(ws) = default_ws {
            assert!(
                db.create_user_in_workspace(&NewWorkspaceUser {
                    user_id: "usr_member_m3",
                    username: "bob_member",
                    email: None,
                    password_hash: &mh,
                    role: "member",
                    workspace_id: &ws.id,
                    workspace_role: "member",
                })
                .await
                .is_ok()
            );
            let bob_auth = login_user(&router, "bob_member", "member-password-no-disconnect").await;
            assert!(bob_auth.is_some());
            if let Some((bob_cookie, bob_csrf)) = bob_auth {
                let unauth_disc = Request::builder()
                    .method(Method::POST)
                    .uri("/admin/api/providers/mock_alpha/disconnect")
                    .header(header::HOST, "127.0.0.1:8080")
                    .header(header::COOKIE, &bob_cookie)
                    .header(CSRF_HEADER_NAME, &bob_csrf)
                    .body(Body::empty());
                assert!(unauth_disc.is_ok());
                if let Ok(req) = unauth_disc {
                    let Ok(resp) = router.clone().oneshot(req).await;
                    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
                }
            }
        }
    }

    // 7. Admin disconnects provider cleanly.
    let disc_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/providers/mock_alpha/disconnect")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .body(Body::empty());
    assert!(disc_req.is_ok());
    if let Ok(req) = disc_req {
        let Ok(resp) = router.oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    db.close().await;
}

#[tokio::test]
async fn oauth_http_flow_enforces_redirect_uri_state_replay_and_refresh() {
    let env = setup_provider_app().await;
    assert!(env.is_some());
    let Some((_tmp, db, router, _setup)) = env else {
        return;
    };

    let auth = login_user(&router, "admin", "very-strong-admin-password-m3").await;
    assert!(auth.is_some());
    let Some((cookie, csrf)) = auth else {
        return;
    };

    // 1. Arbitrary redirect URI rejected (400 oauth_redirect_mismatch).
    let bad_redir = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/providers/mock_alpha/oauth/start")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "redirect_uri": "https://evil.example/cb" }).to_string(),
        ));
    assert!(bad_redir.is_ok());
    if let Ok(req) = bad_redir {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 2. Start OAuth flow -> extract state from authorization_url.
    let start_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/providers/mock_alpha/oauth/start")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"));
    assert!(start_req.is_ok());
    let Ok(start_req) = start_req else {
        return;
    };
    let Ok(start_resp) = router.clone().oneshot(start_req).await;
    assert_eq!(start_resp.status(), StatusCode::OK);
    let bytes = start_resp.into_body().collect().await.map(|c| c.to_bytes());
    assert!(bytes.is_ok());
    let Ok(bytes) = bytes else {
        return;
    };
    let val: Result<Value, _> = serde_json::from_slice(&bytes);
    assert!(val.is_ok());
    let auth_url_str = val.ok().and_then(|v| {
        v.get("authorization_url")
            .and_then(Value::as_str)
            .map(str::to_owned)
    });
    assert!(auth_url_str.is_some());
    let Some(auth_url_str) = auth_url_str else {
        return;
    };

    let parsed = Url::parse(&auth_url_str).ok();
    assert!(parsed.is_some());
    let state_param = parsed.as_ref().and_then(|u| {
        u.query_pairs()
            .find(|(k, _)| k == "state")
            .map(|(_, v)| v.into_owned())
    });
    assert!(parsed.as_ref().is_some_and(|u| {
        u.query_pairs()
            .any(|(k, v)| k == "code_challenge_method" && v == "S256")
    }));
    assert!(state_param.is_some());
    let Some(state_param) = state_param else {
        return;
    };

    // 3. Forged state MUST fail (400 oauth_invalid_state).
    let forged_cb = Request::builder()
        .uri("/oauth/mock_alpha/callback?state=forged-state&code=code123")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .body(Body::empty());
    assert!(forged_cb.is_ok());
    if let Ok(req) = forged_cb {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 4. Valid callback succeeds and does not leak raw tokens.
    let valid_cb = Request::builder()
        .uri(format!(
            "/oauth/mock_alpha/callback?state={state_param}&code=auth-code-ok"
        ))
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .body(Body::empty());
    assert!(valid_cb.is_ok());
    if let Ok(req) = valid_cb {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp
            .into_body()
            .collect()
            .await
            .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned());
        assert!(text.is_ok());
        if let Ok(text) = text {
            assert!(text.contains("\"auth_method\":\"oauth\""));
            assert!(text.contains("\"status\":\"connected\""));
            assert!(!text.contains("mock-access-auth-code-ok"));
            assert!(!text.contains("mock-refresh-auth-code-ok"));
        }
    }

    // 5. Replay of exact same callback state MUST fail (400 oauth_invalid_state).
    let replay_cb = Request::builder()
        .uri(format!(
            "/oauth/mock_alpha/callback?state={state_param}&code=auth-code-ok"
        ))
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .body(Body::empty());
    assert!(replay_cb.is_ok());
    if let Ok(req) = replay_cb {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    // 6. OAuth token refresh endpoint succeeds.
    let refresh_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/providers/mock_alpha/oauth/refresh")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::COOKIE, &cookie)
        .header(CSRF_HEADER_NAME, &csrf)
        .body(Body::empty());
    assert!(refresh_req.is_ok());
    if let Ok(req) = refresh_req {
        let Ok(resp) = router.oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    db.close().await;
}

#[test]
fn cli_providers_list_and_models_list_work_without_mock_in_production_binary() {
    let bin = env!("CARGO_BIN_EXE_open-gw");
    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else {
        return;
    };

    let list = Command::new(bin)
        .args(["providers", "list", "--data-dir"])
        .arg(tmp.path())
        .output();
    assert!(list.is_ok());
    if let Ok(out) = list {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("openai"));
        assert!(stdout.contains("unverified"));
        assert!(!stdout.contains("mock_alpha"));
    }
}
