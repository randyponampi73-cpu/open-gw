use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use open_config::{OpenConfig, StorageConfig};
use open_core::{AppMode, ErrorEnvelope};
use open_identity::{IdentityService, SetupRequest};
use open_security::{KeyRing, MasterKey, MasterKeySource, hash_password};
use open_server::admin_api::CSRF_HEADER_NAME;
use open_server::http::{AppState, build_router};
use open_storage::Database;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

async fn setup_app(
    mode: AppMode,
    rate_limit_rpm: u32,
    max_body_bytes: usize,
) -> Option<(TempDir, Database, axum::Router, open_identity::SetupResult)> {
    let tmp = TempDir::new().ok()?;
    let mut cfg = OpenConfig {
        mode,
        storage: StorageConfig {
            data_dir: tmp.path().to_path_buf(),
            database_path: None,
            max_connections: 4,
            busy_timeout_ms: 5_000,
        },
        ..OpenConfig::default()
    };
    cfg.security.rate_limit_rpm = rate_limit_rpm;
    cfg.security.max_body_bytes = max_body_bytes;

    let db = Database::connect_and_migrate(&cfg.storage).await.ok()?;
    let key = MasterKey::generate("v1").ok()?;
    let ring = KeyRing::from_single(key, MasterKeySource::InMemory);
    let setup = IdentityService::bootstrap_setup(
        &db,
        &ring,
        SetupRequest {
            username: "admin".to_owned(),
            email: Some("admin@open.local".to_owned()),
            workspace_name: "Default Workspace".to_owned(),
            project_name: "Default Project".to_owned(),
        },
        "very-strong-admin-password-2026",
    )
    .await
    .ok()?;

    let router = build_router(AppState::from_config(db.clone(), &cfg));
    Some((tmp, db, router, setup))
}

async fn response_json(resp: axum::response::Response) -> Option<Value> {
    let bytes = resp.into_body().collect().await.ok()?.to_bytes();
    serde_json::from_slice(&bytes).ok()
}

fn extract_session_cookie_pair(resp: &axum::response::Response) -> Option<String> {
    let raw = resp.headers().get(header::SET_COOKIE)?.to_str().ok()?;
    Some(raw.split(';').next()?.trim().to_owned())
}

#[tokio::test]
async fn local_mode_blocks_dns_rebinding_host_and_cross_origin_requests() {
    let env = setup_app(AppMode::Local, 120, 1_048_576).await;
    assert!(env.is_some());
    let Some((_tmp, db, router, _setup)) = env else {
        return;
    };

    // Host: evil.attacker.example must be blocked with 403 invalid_host.
    let rebind_req = Request::builder()
        .uri("/health")
        .header(header::HOST, "evil.attacker.example")
        .body(Body::empty());
    assert!(rebind_req.is_ok());
    if let Ok(req) = rebind_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.into_body().collect().await.map(|c| c.to_bytes());
        assert!(body.is_ok());
        if let Ok(body) = body {
            let env: Result<ErrorEnvelope, _> = serde_json::from_slice(&body);
            assert!(matches!(env, Ok(ref e) if e.error.code == "invalid_host"));
        }
    }

    // Cross-origin POST must be blocked with 403 invalid_origin.
    let bad_origin_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/login")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::ORIGIN, "https://evil.attacker.example")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "username": "admin",
                "password": "very-strong-admin-password-2026"
            })
            .to_string(),
        ));
    assert!(bad_origin_req.is_ok());
    if let Ok(req) = bad_origin_req {
        let Ok(resp) = router.oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body = resp.into_body().collect().await.map(|c| c.to_bytes());
        assert!(body.is_ok());
        if let Ok(body) = body {
            let env: Result<ErrorEnvelope, _> = serde_json::from_slice(&body);
            assert!(matches!(env, Ok(ref e) if e.error.code == "invalid_origin"));
        }
    }

    db.close().await;
}

#[tokio::test]
async fn admin_session_csrf_projects_api_keys_isolation_and_audit_logs() {
    let env = setup_app(AppMode::Local, 120, 1_048_576).await;
    assert!(env.is_some());
    let Some((_tmp, db, router, setup)) = env else {
        return;
    };

    // 1. Login with valid loopback Origin.
    let login_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/login")
        .header(header::HOST, "localhost:8080")
        .header(header::ORIGIN, "http://localhost:8080")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "username": "admin",
                "password": "very-strong-admin-password-2026"
            })
            .to_string(),
        ));
    assert!(login_req.is_ok());
    let Ok(login_req) = login_req else {
        return;
    };
    let Ok(login_resp) = router.clone().oneshot(login_req).await;
    assert_eq!(login_resp.status(), StatusCode::OK);

    let set_cookie = login_resp
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    assert!(set_cookie.is_some());
    if let Some(ref sc) = set_cookie {
        assert!(sc.contains("HttpOnly"));
        assert!(sc.contains("SameSite=Strict"));
    }

    let cookie_pair = extract_session_cookie_pair(&login_resp);
    assert!(cookie_pair.is_some());
    let Some(cookie_pair) = cookie_pair else {
        return;
    };

    let login_body = response_json(login_resp).await;
    assert!(login_body.is_some());
    let csrf = login_body
        .as_ref()
        .and_then(|v| v.get("csrf_token"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    assert!(csrf.is_some());
    let Some(csrf) = csrf else {
        return;
    };
    // Ensure password_hash is NEVER serialized.
    assert!(
        login_body
            .as_ref()
            .and_then(|v| v.pointer("/user/password_hash"))
            .is_none()
    );

    // 2. State-changing request WITHOUT CSRF token must fail with 403 invalid_csrf.
    let no_csrf_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/projects")
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "slug": "app-two", "name": "App Two" }).to_string(),
        ));
    assert!(no_csrf_req.is_ok());
    if let Ok(req) = no_csrf_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let j = response_json(resp).await;
        assert_eq!(
            j.as_ref()
                .and_then(|v| v.pointer("/error/code"))
                .and_then(Value::as_str),
            Some("invalid_csrf")
        );
    }

    // 3. Create project WITH valid CSRF succeeds.
    let create_proj_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/projects")
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
        .header(CSRF_HEADER_NAME, &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "slug": "app-two", "name": "App Two" }).to_string(),
        ));
    assert!(create_proj_req.is_ok());
    let Ok(create_proj_req) = create_proj_req else {
        return;
    };
    let Ok(create_proj_resp) = router.clone().oneshot(create_proj_req).await;
    assert_eq!(create_proj_resp.status(), StatusCode::CREATED);

    // 4. Mint OPEN API key for default project.
    let create_key_req = Request::builder()
        .method(Method::POST)
        .uri(format!("/admin/api/projects/{}/api-keys", setup.project.id))
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
        .header(CSRF_HEADER_NAME, &csrf)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({ "name": "backend-app", "scopes": ["gateway:chat"] }).to_string(),
        ));
    assert!(create_key_req.is_ok());
    let Ok(create_key_req) = create_key_req else {
        return;
    };
    let Ok(create_key_resp) = router.clone().oneshot(create_key_req).await;
    assert_eq!(create_key_resp.status(), StatusCode::CREATED);
    let key_json = response_json(create_key_resp).await;
    let raw_api_key = key_json
        .as_ref()
        .and_then(|v| v.get("api_key"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let key_id = key_json
        .as_ref()
        .and_then(|v| v.pointer("/key/id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    assert!(
        raw_api_key
            .as_deref()
            .is_some_and(|k| k.starts_with("sk-open-"))
    );
    assert!(key_id.is_some());
    let (Some(raw_api_key), Some(key_id)) = (raw_api_key, key_id) else {
        return;
    };

    // 5. Listing API keys NEVER returns secret or secret_hash.
    let list_keys_req = Request::builder()
        .uri(format!("/admin/api/projects/{}/api-keys", setup.project.id))
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
        .body(Body::empty());
    assert!(list_keys_req.is_ok());
    if let Ok(req) = list_keys_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp
            .into_body()
            .collect()
            .await
            .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned());
        assert!(text.is_ok());
        if let Ok(text) = text {
            assert!(!text.contains(&raw_api_key));
            assert!(!text.contains("secret_hash"));
        }
    }

    // 6. API key authenticates on /v1/auth/whoami, but CANNOT access /admin/api/projects.
    let whoami_req = Request::builder()
        .uri("/v1/auth/whoami")
        .header(header::HOST, "localhost:8080")
        .header(header::AUTHORIZATION, format!("Bearer {raw_api_key}"))
        .body(Body::empty());
    assert!(whoami_req.is_ok());
    if let Ok(req) = whoami_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let j = response_json(resp).await;
        assert_eq!(
            j.as_ref()
                .and_then(|v| v.pointer("/principal/project_id"))
                .and_then(Value::as_str),
            Some(setup.project.id.as_str())
        );
    }

    let api_key_on_admin = Request::builder()
        .uri("/admin/api/projects")
        .header(header::HOST, "localhost:8080")
        .header(header::AUTHORIZATION, format!("Bearer {raw_api_key}"))
        .body(Body::empty());
    assert!(api_key_on_admin.is_ok());
    if let Ok(req) = api_key_on_admin {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 7. Revoke API key -> immediate rejection on /v1/auth/whoami.
    let revoke_req = Request::builder()
        .method(Method::DELETE)
        .uri(format!(
            "/admin/api/projects/{}/api-keys/{key_id}",
            setup.project.id
        ))
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
        .header(CSRF_HEADER_NAME, &csrf)
        .body(Body::empty());
    assert!(revoke_req.is_ok());
    if let Ok(req) = revoke_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let revoked_whoami = Request::builder()
        .uri("/v1/auth/whoami")
        .header(header::HOST, "localhost:8080")
        .header(header::AUTHORIZATION, format!("Bearer {raw_api_key}"))
        .body(Body::empty());
    assert!(revoked_whoami.is_ok());
    if let Ok(req) = revoked_whoami {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 8. Audit logs record security actions with zero secret leakage.
    let audit_req = Request::builder()
        .uri("/admin/api/audit-logs?limit=20")
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
        .body(Body::empty());
    assert!(audit_req.is_ok());
    if let Ok(req) = audit_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp
            .into_body()
            .collect()
            .await
            .map(|c| String::from_utf8_lossy(&c.to_bytes()).into_owned());
        assert!(text.is_ok());
        if let Ok(text) = text {
            assert!(text.contains("auth.login"));
            assert!(text.contains("project.created"));
            assert!(text.contains("api_key.created"));
            assert!(text.contains("api_key.revoked"));
            assert!(!text.contains(&raw_api_key));
            assert!(!text.contains("very-strong-admin-password-2026"));
        }
    }

    // 9. Logout revokes session so subsequent /admin/api/auth/me returns 401.
    let logout_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/logout")
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
        .header(CSRF_HEADER_NAME, &csrf)
        .body(Body::empty());
    assert!(logout_req.is_ok());
    if let Ok(req) = logout_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let me_after_logout = Request::builder()
        .uri("/admin/api/auth/me")
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
        .body(Body::empty());
    assert!(me_after_logout.is_ok());
    if let Ok(req) = me_after_logout {
        let Ok(resp) = router.oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    db.close().await;
}

#[tokio::test]
async fn cross_workspace_member_cannot_access_other_workspace_projects_or_manage_keys() {
    let env = setup_app(AppMode::Local, 120, 1_048_576).await;
    assert!(env.is_some());
    let Some((_tmp, db, router, setup)) = env else {
        return;
    };

    // Create second workspace + member user.
    assert!(
        db.create_workspace("ws_other", "other-ws", "Other Workspace", false)
            .await
            .is_ok()
    );
    let pw_hash = hash_password("member-password-isolated-2026");
    assert!(pw_hash.is_ok());
    let Ok(pw_hash) = pw_hash else {
        return;
    };
    assert!(
        db.create_user_in_workspace(&open_storage::NewWorkspaceUser {
            user_id: "usr_other",
            username: "other_member",
            email: None,
            password_hash: &pw_hash,
            role: "member",
            workspace_id: "ws_other",
            workspace_role: "member",
        })
        .await
        .is_ok()
    );

    let login_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/login")
        .header(header::HOST, "localhost:8080")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "username": "other_member",
                "password": "member-password-isolated-2026"
            })
            .to_string(),
        ));
    assert!(login_req.is_ok());
    let Ok(login_req) = login_req else {
        return;
    };
    let Ok(login_resp) = router.clone().oneshot(login_req).await;
    assert_eq!(login_resp.status(), StatusCode::OK);
    let cookie_pair = extract_session_cookie_pair(&login_resp);
    assert!(cookie_pair.is_some());
    let Some(cookie_pair) = cookie_pair else {
        return;
    };

    // Other member's project list must NOT contain workspace 1's default project.
    let list_req = Request::builder()
        .uri("/admin/api/projects")
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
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
            assert!(!text.contains(&setup.project.id));
        }
    }

    // Other member CANNOT read API keys in workspace 1's project (403 forbidden).
    let keys_req = Request::builder()
        .uri(format!("/admin/api/projects/{}/api-keys", setup.project.id))
        .header(header::HOST, "localhost:8080")
        .header(header::COOKIE, &cookie_pair)
        .body(Body::empty());
    assert!(keys_req.is_ok());
    if let Ok(req) = keys_req {
        let Ok(resp) = router.oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    db.close().await;
}

#[tokio::test]
async fn enforces_body_size_limit_and_rate_limit() {
    let env = setup_app(AppMode::Local, 2, 1_024).await;
    assert!(env.is_some());
    let Some((_tmp, db, router, _setup)) = env else {
        return;
    };

    // 1. Oversized body (> 1024 bytes) rejected with 413 Payload Too Large.
    let huge_body = format!(
        "{{\"username\":\"admin\",\"password\":\"{}\"}}",
        "a".repeat(2048)
    );
    let huge_req = Request::builder()
        .method(Method::POST)
        .uri("/admin/api/auth/login")
        .header(header::HOST, "localhost:8080")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(huge_body));
    assert!(huge_req.is_ok());
    if let Ok(req) = huge_req {
        let Ok(resp) = router.clone().oneshot(req).await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    // 2. Rate limit (rpm = 2): 1st & 2nd requests pass limiter (first already recorded above -> 2nd passes, 3rd returns 429).
    let mut got_429 = false;
    for _ in 0..3 {
        let req = Request::builder()
            .uri("/v1/auth/whoami")
            .header(header::HOST, "localhost:8080")
            .body(Body::empty());
        assert!(req.is_ok());
        if let Ok(req) = req {
            let Ok(resp) = router.clone().oneshot(req).await;
            if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                got_429 = true;
                let j = response_json(resp).await;
                assert_eq!(
                    j.as_ref()
                        .and_then(|v| v.pointer("/error/code"))
                        .and_then(Value::as_str),
                    Some("rate_limit_exceeded")
                );
                break;
            }
        }
    }
    assert!(
        got_429,
        "expected 429 Too Many Requests after exceeding rate limit"
    );

    db.close().await;
}
