use std::process::Command;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use open_auth::AuthService;
use open_config::{OpenConfig, StorageConfig};
use open_core::AppMode;
use open_identity::{IdentityService, SetupRequest};
use open_mock_providers::{MockProvider, MockScenario};
use open_oauth::ProviderConnectionService;
use open_provider::ProviderRegistry;
use open_security::{KeyRing, MasterKey, MasterKeySource, SecretString};
use open_server::admin_api::CSRF_HEADER_NAME;
use open_server::http::{AppState, REQUEST_ID_HEADER, build_router};
use open_storage::Database;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

async fn send_req(
    router: &axum::Router,
    method: Method,
    uri: &str,
    headers_extra: &[(&str, &str)],
    body: Option<Value>,
) -> Option<(StatusCode, axum::http::HeaderMap, String)> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8080")
        .header(REQUEST_ID_HEADER, "req-m5-m8");

    for (k, v) in headers_extra {
        b = b.header(*k, *v);
    }

    let req_body = if let Some(val) = body {
        b = b.header(header::CONTENT_TYPE, "application/json");
        Body::from(val.to_string())
    } else {
        Body::empty()
    };

    let req = b.body(req_body).ok()?;
    let Ok(resp) = router.clone().oneshot(req).await;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.ok()?.to_bytes();
    let text = String::from_utf8(bytes.to_vec()).ok()?;
    Some((status, headers, text))
}

#[tokio::test]
async fn m5_conversations_stateless_vs_stateful_cross_provider_and_project_isolation() {
    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else {
        return;
    };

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
    let db = Database::connect_and_migrate(&cfg.storage).await;
    assert!(db.is_ok());
    let Ok(db) = db else {
        return;
    };

    let key = MasterKey::generate("v1").ok();
    assert!(key.is_some());
    let Some(key) = key else {
        return;
    };
    let ring = Arc::new(KeyRing::from_single(key, MasterKeySource::InMemory));
    let setup = IdentityService::bootstrap_setup(
        &db,
        &ring,
        SetupRequest {
            username: "admin".to_owned(),
            email: None,
            workspace_name: "Default".to_owned(),
            project_name: "Project A".to_owned(),
        },
        "strong-m5-acceptance-password",
    )
    .await;
    assert!(setup.is_ok());
    let Ok(setup) = setup else {
        return;
    };

    let mut reg = ProviderRegistry::built_in_catalog();
    assert!(
        reg.register_adapter(Arc::new(MockProvider::new("mock_a", MockScenario::Success)))
            .is_ok()
    );
    assert!(
        reg.register_adapter(Arc::new(MockProvider::new("mock_b", MockScenario::Success)))
            .is_ok()
    );
    let registry = Arc::new(reg);
    assert!(
        ProviderConnectionService::sync_catalog(&db, &registry)
            .await
            .is_ok()
    );

    for pid in ["mock_a", "mock_b"] {
        let s = SecretString::new(format!("secret-{pid}"));
        assert!(
            ProviderConnectionService::connect_byo_api_key(
                &db,
                &registry,
                &ring,
                &setup.workspace.id,
                Some(setup.admin_user_id.as_str()),
                pid,
                Some(pid),
                &s,
                None,
            )
            .await
            .is_ok()
        );
    }

    let key_a = AuthService::create_api_key(
        &db,
        &setup.workspace.id,
        &setup.project.id,
        Some(setup.admin_user_id.as_str()),
        "key-a",
        &[],
        None,
        None,
        None,
    )
    .await;
    assert!(key_a.is_ok());
    let Ok(key_a) = key_a else {
        return;
    };
    let bearer_a = format!("Bearer {}", key_a.plaintext_key.expose_secret());

    let proj_b =
        IdentityService::create_project(&db, &setup.workspace.id, "proj-b", "Project B").await;
    assert!(proj_b.is_ok());
    let Ok(proj_b) = proj_b else {
        return;
    };
    let key_b = AuthService::create_api_key(
        &db,
        &setup.workspace.id,
        &proj_b.id,
        Some(setup.admin_user_id.as_str()),
        "key-b",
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
    let bearer_b = format!("Bearer {}", key_b.plaintext_key.expose_secret());

    let router = build_router(AppState::with_provider_engine(
        db.clone(),
        &cfg,
        registry,
        Some(ring),
    ));

    // 1. Stateless chat does NOT create a conversation.
    let stateless = send_req(
        &router,
        Method::POST,
        "/v1/chat/completions",
        &[("authorization", &bearer_a)],
        Some(json!({
            "model": "mock_a/mock_a-text",
            "messages": [{"role": "user", "content": "Stateless ping"}]
        })),
    )
    .await;
    assert!(stateless.is_some());
    if let Some((st, _, body)) = stateless {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert!(val["open"]["conversation_id"].is_null());
    }

    // 2. Stateful chat with open.create_conversation: true on mock_a.
    let turn1 = send_req(
        &router,
        Method::POST,
        "/v1/chat/completions",
        &[("authorization", &bearer_a)],
        Some(json!({
            "model": "mock_a/mock_a-text",
            "messages": [{"role": "user", "content": "Turn 1 hello"}],
            "open": { "create_conversation": true }
        })),
    )
    .await;
    assert!(turn1.is_some());
    let mut conv_id = String::new();
    if let Some((st, _, body)) = turn1 {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        conv_id = val["open"]["conversation_id"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        assert!(conv_id.starts_with("conv_"));
        assert_eq!(
            val["choices"][0]["message"]["content"],
            "mock-response:mock_a:mock_a-text:msgs=1"
        );
    }

    // 3. Continue the SAME conversation on a DIFFERENT provider (mock_b)!
    // mock_b receives 3 canonical messages (turn1 user + turn1 assistant + turn2 user).
    let turn2 = send_req(
        &router,
        Method::POST,
        "/v1/chat/completions",
        &[("authorization", &bearer_a)],
        Some(json!({
            "model": "mock_b/mock_b-text",
            "messages": [{"role": "user", "content": "Turn 2 via provider B"}],
            "open": { "conversation_id": conv_id }
        })),
    )
    .await;
    assert!(turn2.is_some());
    if let Some((st, _, body)) = turn2 {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["open"]["provider_id"], "mock_b");
        assert_eq!(
            val["choices"][0]["message"]["content"],
            "mock-response:mock_b:mock_b-text:msgs=3"
        );
    }

    // 4. Inspect stored messages -> 4 messages with per-turn provider attribution.
    let msgs = send_req(
        &router,
        Method::GET,
        &format!("/v1/conversations/{conv_id}/messages"),
        &[("authorization", &bearer_a)],
        None,
    )
    .await;
    assert!(msgs.is_some());
    if let Some((st, _, body)) = msgs {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["messages"].as_array().map(Vec::len), Some(4));
        assert_eq!(val["messages"][1]["provider_id"], "mock_a");
        assert_eq!(val["messages"][3]["provider_id"], "mock_b");
    }

    // 5. Strict cross-project isolation: Project B MUST get 404 on Project A's conversation!
    let cross = send_req(
        &router,
        Method::GET,
        &format!("/v1/conversations/{conv_id}"),
        &[("authorization", &bearer_b)],
        None,
    )
    .await;
    assert!(cross.is_some());
    if let Some((st, _, _)) = cross {
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    // 6. Delete conversation and verify 404 afterward.
    let del = send_req(
        &router,
        Method::DELETE,
        &format!("/v1/conversations/{conv_id}"),
        &[("authorization", &bearer_a)],
        None,
    )
    .await;
    assert!(del.is_some());
    if let Some((st, _, _)) = del {
        assert_eq!(st, StatusCode::OK);
    }

    let after_del = send_req(
        &router,
        Method::GET,
        &format!("/v1/conversations/{conv_id}"),
        &[("authorization", &bearer_a)],
        None,
    )
    .await;
    assert!(after_del.is_some());
    if let Some((st, _, _)) = after_del {
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    db.close().await;
}

#[tokio::test]
async fn m6_priority_routing_fallback_no_safety_fallback_cooldown_and_idempotency() {
    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else {
        return;
    };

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
    let db = Database::connect_and_migrate(&cfg.storage).await;
    assert!(db.is_ok());
    let Ok(db) = db else {
        return;
    };

    let key = MasterKey::generate("v1").ok();
    assert!(key.is_some());
    let Some(key) = key else {
        return;
    };
    let ring = Arc::new(KeyRing::from_single(key, MasterKeySource::InMemory));
    let setup = IdentityService::bootstrap_setup(
        &db,
        &ring,
        SetupRequest {
            username: "admin".to_owned(),
            email: None,
            workspace_name: "Default".to_owned(),
            project_name: "Routing Project".to_owned(),
        },
        "strong-m6-routing-password",
    )
    .await;
    assert!(setup.is_ok());
    let Ok(setup) = setup else {
        return;
    };

    let mock_rl = Arc::new(MockProvider::new("mock_rl", MockScenario::RateLimit));
    let mock_safety = Arc::new(MockProvider::new(
        "mock_safety",
        MockScenario::SafetyRefusal,
    ));
    let mock_ok = Arc::new(MockProvider::new("mock_ok", MockScenario::Success));

    let mut reg = ProviderRegistry::built_in_catalog();
    assert!(reg.register_adapter(mock_rl.clone()).is_ok());
    assert!(reg.register_adapter(mock_safety.clone()).is_ok());
    assert!(reg.register_adapter(mock_ok.clone()).is_ok());
    let registry = Arc::new(reg);
    assert!(
        ProviderConnectionService::sync_catalog(&db, &registry)
            .await
            .is_ok()
    );

    for pid in ["mock_rl", "mock_safety", "mock_ok"] {
        let s = SecretString::new(format!("secret-{pid}"));
        assert!(
            ProviderConnectionService::connect_byo_api_key(
                &db,
                &registry,
                &ring,
                &setup.workspace.id,
                Some(setup.admin_user_id.as_str()),
                pid,
                Some(pid),
                &s,
                None,
            )
            .await
            .is_ok()
        );
    }

    let api_key = AuthService::create_api_key(
        &db,
        &setup.workspace.id,
        &setup.project.id,
        Some(setup.admin_user_id.as_str()),
        "routing-key",
        &[],
        None,
        None,
        None,
    )
    .await;
    assert!(api_key.is_ok());
    let Ok(api_key) = api_key else {
        return;
    };
    let bearer = format!("Bearer {}", api_key.plaintext_key.expose_secret());

    let router = build_router(AppState::with_provider_engine(
        db.clone(),
        &cfg,
        registry,
        Some(ring),
    ));

    // Sign in as admin to configure Priority routing policies.
    let login = send_req(
        &router,
        Method::POST,
        "/admin/api/auth/login",
        &[],
        Some(json!({"username": "admin", "password": "strong-m6-routing-password"})),
    )
    .await;
    assert!(login.is_some());
    let Some((_, login_headers, login_body)) = login else {
        return;
    };
    let cookie = login_headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .unwrap_or("")
        .to_owned();
    let login_val: Value = serde_json::from_str(&login_body).unwrap_or_default();
    let csrf = login_val["csrf_token"].as_str().unwrap_or("").to_owned();

    // 1. Configure Priority policy: mock_rl -> mock_ok (0 retries so fallback is immediate).
    let put_pol = send_req(
        &router,
        Method::PUT,
        &format!("/admin/api/projects/{}/routing-policy", setup.project.id),
        &[("cookie", &cookie), (CSRF_HEADER_NAME, &csrf)],
        Some(json!({
            "name": "default",
            "mode": "priority",
            "max_retries": 0,
            "cooldown_secs": 60,
            "targets": [
                {"provider_id": "mock_rl", "model_id": "mock_rl-text"},
                {"provider_id": "mock_ok", "model_id": "mock_ok-text"}
            ]
        })),
    )
    .await;
    assert!(put_pol.is_some());
    if let Some((st, _, _)) = put_pol {
        assert_eq!(st, StatusCode::OK);
    }

    // 2. Call `open-auto` with Idempotency-Key -> falls back from mock_rl to mock_ok!
    let payload = json!({
        "model": "open-auto",
        "messages": [{"role": "user", "content": "Fallback test"}]
    });
    let r1 = send_req(
        &router,
        Method::POST,
        "/v1/chat/completions",
        &[("authorization", &bearer), ("idempotency-key", "idem-001")],
        Some(payload.clone()),
    )
    .await;
    assert!(r1.is_some());
    if let Some((st, _, body)) = r1 {
        assert_eq!(st, StatusCode::OK);
        let val: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(val["open"]["provider_id"], "mock_ok");
        assert_eq!(val["open"]["fallback_used"], true);
        assert!(
            val["open"]["routing_explanation"]
                .as_str()
                .unwrap_or("")
                .contains("mock_rl/mock_rl-text")
        );
    }
    assert_eq!(mock_rl.calls(), 1);
    assert_eq!(mock_ok.calls(), 1);

    // 3. Replaying same Idempotency-Key + same payload returns cached response without calling providers!
    let r2 = send_req(
        &router,
        Method::POST,
        "/v1/chat/completions",
        &[("authorization", &bearer), ("idempotency-key", "idem-001")],
        Some(payload),
    )
    .await;
    assert!(r2.is_some());
    if let Some((st, headers, _)) = r2 {
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            headers
                .get("x-idempotency-replayed")
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );
    }
    assert_eq!(mock_ok.calls(), 1, "idempotency replay must not re-invoke");

    // 4. Reusing same Idempotency-Key with DIFFERENT payload returns 409 conflict!
    let r_conflict = send_req(
        &router,
        Method::POST,
        "/v1/chat/completions",
        &[("authorization", &bearer), ("idempotency-key", "idem-001")],
        Some(json!({
            "model": "open-auto",
            "messages": [{"role": "user", "content": "Different body"}]
        })),
    )
    .await;
    assert!(r_conflict.is_some());
    if let Some((st, _, body)) = r_conflict {
        assert_eq!(st, StatusCode::CONFLICT);
        assert!(body.contains("idempotency_key_conflict"));
    }

    // 5. Verify mock_rl is now in active cooldown, so next call skips mock_rl completely!
    let r3 = send_req(
        &router,
        Method::POST,
        "/v1/chat/completions",
        &[("authorization", &bearer)],
        Some(json!({
            "model": "open-auto",
            "messages": [{"role": "user", "content": "Cooldown skip check"}]
        })),
    )
    .await;
    assert!(r3.is_some());
    if let Some((st, _, _)) = r3 {
        assert_eq!(st, StatusCode::OK);
    }
    assert_eq!(
        mock_rl.calls(),
        1,
        "mock_rl in cooldown must be skipped without re-invoking"
    );
    assert_eq!(mock_ok.calls(), 2);

    // 6. Safety refusal MUST NEVER fallback to mock_ok (PRD Section 8.2)!
    let put_safety = send_req(
        &router,
        Method::PUT,
        &format!("/admin/api/projects/{}/routing-policy", setup.project.id),
        &[("cookie", &cookie), (CSRF_HEADER_NAME, &csrf)],
        Some(json!({
            "name": "default",
            "mode": "priority",
            "max_retries": 2,
            "cooldown_secs": 30,
            "targets": [
                {"provider_id": "mock_safety", "model_id": "mock_safety-text"},
                {"provider_id": "mock_ok", "model_id": "mock_ok-text"}
            ]
        })),
    )
    .await;
    assert!(put_safety.is_some());

    let safety_resp = send_req(
        &router,
        Method::POST,
        "/v1/chat/completions",
        &[("authorization", &bearer)],
        Some(json!({
            "model": "open-auto",
            "messages": [{"role": "user", "content": "trigger safety"}]
        })),
    )
    .await;
    assert!(safety_resp.is_some());
    if let Some((st, _, body)) = safety_resp {
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(body.contains("provider_safety_refusal"));
    }
    assert_eq!(
        mock_ok.calls(),
        2,
        "SafetyRefusal must NEVER fallback to secondary provider"
    );

    db.close().await;
}

#[tokio::test]
async fn m7_m8_dashboard_one_click_web_setup_backup_and_cli_ops() {
    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else {
        return;
    };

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
    let db = Database::connect_and_migrate(&cfg.storage).await;
    assert!(db.is_ok());
    let Ok(db) = db else {
        return;
    };

    let router = build_router(AppState::from_config(db.clone(), &cfg));

    // 1. Embedded Dashboard HTML + assets served with strict CSP.
    let home = send_req(&router, Method::GET, "/", &[], None).await;
    assert!(home.is_some());
    if let Some((st, headers, body)) = home {
        assert_eq!(st, StatusCode::OK);
        assert!(headers.contains_key("content-security-policy"));
        assert!(body.contains("OPEN — Universal AI Gateway"));
    }

    let js = send_req(&router, Method::GET, "/assets/app.js", &[], None).await;
    assert!(js.is_some());
    if let Some((st, _, body)) = js {
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("/admin/api/setup"));
    }

    // 2. Setup status reports uninitialized & web_setup_allowed in Local Mode.
    let st_before = send_req(&router, Method::GET, "/admin/api/setup/status", &[], None).await;
    assert!(st_before.is_some());
    if let Some((st, _, body)) = st_before {
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(v["initialized"], false);
        assert_eq!(v["web_setup_allowed"], true);
    }

    // 3. One-Click Browser Setup initializes master key, admin, session cookie, CSRF, and starter API key!
    let setup_resp = send_req(
        &router,
        Method::POST,
        "/admin/api/setup",
        &[],
        Some(json!({
            "username": "admin",
            "workspace_name": "My Local Gateway",
            "project_name": "Main App",
            "password": "super-secure-one-click-pass",
            "create_default_api_key": true
        })),
    )
    .await;
    assert!(setup_resp.is_some());
    let Some((st, headers, body)) = setup_resp else {
        return;
    };
    assert_eq!(st, StatusCode::CREATED);
    let cookie = headers
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .unwrap_or("")
        .to_owned();
    assert!(cookie.starts_with("open_session="));

    let setup_val: Value = serde_json::from_str(&body).unwrap_or_default();
    let csrf = setup_val["csrf_token"].as_str().unwrap_or("").to_owned();
    let starter_key = setup_val["starter_api_key"].as_str().unwrap_or("");
    assert!(starter_key.starts_with("sk-open-"));

    // 4. Subsequent POST /admin/api/setup is immediately rejected with 409 Conflict!
    let replay_setup = send_req(
        &router,
        Method::POST,
        "/admin/api/setup",
        &[],
        Some(json!({
            "username": "hacker",
            "password": "another-strong-password-123"
        })),
    )
    .await;
    assert!(replay_setup.is_some());
    if let Some((st2, _, _)) = replay_setup {
        assert_eq!(st2, StatusCode::CONFLICT);
    }

    // 5. Dashboard Overview & Settings work immediately with issued session cookie.
    let ov = send_req(
        &router,
        Method::GET,
        "/admin/api/overview",
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert!(ov.is_some());
    if let Some((st, _, body)) = ov {
        assert_eq!(st, StatusCode::OK);
        let v: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(v["schema_version"], "6");
        assert_eq!(v["counts"]["api_keys"], 1);
    }

    // 6. Verified Live SQLite Backup via POST /admin/api/backups (CSRF protected).
    let backup = send_req(
        &router,
        Method::POST,
        "/admin/api/backups",
        &[("cookie", &cookie), (CSRF_HEADER_NAME, &csrf)],
        None,
    )
    .await;
    assert!(backup.is_some());
    if let Some((st, _, body)) = backup {
        assert_eq!(st, StatusCode::CREATED);
        let v: Value = serde_json::from_str(&body).unwrap_or_default();
        assert_eq!(v["backup"]["integrity_ok"], true);
        assert_eq!(v["backup"]["schema_version"], "6");
    }

    db.close().await;

    // 7. CLI M8 commands: `status`, `config show`, `backup create`, `backup restore --yes`.
    let bin = env!("CARGO_BIN_EXE_open-gw");

    let status_out = Command::new(bin)
        .args([
            "status",
            "--data-dir",
            &tmp.path().display().to_string(),
            "--json",
        ])
        .output();
    assert!(status_out.is_ok());
    if let Ok(out) = status_out {
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("\"initialized\": true"));
        assert!(text.contains("\"schema_version\": \"6\""));
    }

    let cfg_out = Command::new(bin)
        .args([
            "config",
            "show",
            "--data-dir",
            &tmp.path().display().to_string(),
            "--json",
        ])
        .output();
    assert!(cfg_out.is_ok());
    if let Ok(out) = cfg_out {
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("\"master_key_env_present\""));
    }

    let cli_backup_path = tmp.path().join("cli-snap.db");
    let bak_create = Command::new(bin)
        .args([
            "backup",
            "create",
            "--data-dir",
            &tmp.path().display().to_string(),
            "--output",
            &cli_backup_path.display().to_string(),
        ])
        .output();
    assert!(bak_create.is_ok());
    if let Ok(out) = bak_create {
        assert!(
            out.status.success(),
            "backup create failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(cli_backup_path.exists());
    }

    let restore_dir = TempDir::new().ok();
    assert!(restore_dir.is_some());
    if let Some(rdir) = restore_dir {
        let bak_restore = Command::new(bin)
            .args([
                "backup",
                "restore",
                "--data-dir",
                &rdir.path().display().to_string(),
                &cli_backup_path.display().to_string(),
                "--yes",
            ])
            .output();
        assert!(bak_restore.is_ok());
        if let Ok(out) = bak_restore {
            assert!(
                out.status.success(),
                "backup restore failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(rdir.path().join("open.db").exists());
        }
    }
}
