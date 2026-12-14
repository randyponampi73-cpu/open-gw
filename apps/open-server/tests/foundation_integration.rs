use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use open_config::{ConfigOverrides, MapEnv, StorageConfig};
use open_core::{AppMode, ErrorEnvelope, HealthResponse, HealthStatus};
use open_identity::{IdentityService, SetupRequest};
use open_security::generate_master_key_file;
use open_server::doctor::{CheckStatus, run_doctor};
use open_server::http::{AppState, REQUEST_ID_HEADER, build_router, serve_with_shutdown};
use open_storage::Database;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

fn test_storage(dir: &TempDir) -> StorageConfig {
    StorageConfig {
        data_dir: dir.path().to_path_buf(),
        database_path: None,
        max_connections: 4,
        busy_timeout_ms: 5_000,
    }
}

#[tokio::test]
async fn health_ready_404_405_503_and_security_headers() {
    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else {
        return;
    };

    let db = Database::connect_and_migrate(&test_storage(&tmp)).await;
    assert!(db.is_ok(), "db init failed: {db:?}");
    let Ok(db) = db else {
        return;
    };

    let router = build_router(AppState::new(db.clone(), AppMode::Local));

    // GET /health with valid loopback Host header & custom request ID
    let req = Request::builder()
        .uri("/health")
        .header(header::HOST, "127.0.0.1:8080")
        .header(REQUEST_ID_HEADER, "req-health-check-1")
        .body(Body::empty());
    assert!(req.is_ok());
    let Ok(req) = req else {
        return;
    };

    let Ok(resp) = router.clone().oneshot(req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get(REQUEST_ID_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("req-health-check-1")
    );
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers()
            .get("x-frame-options")
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );

    let bytes = resp.into_body().collect().await.map(|c| c.to_bytes());
    assert!(bytes.is_ok());
    if let Ok(bytes) = bytes {
        let parsed: Result<HealthResponse, _> = serde_json::from_slice(&bytes);
        assert!(parsed.is_ok(), "invalid JSON health response: {parsed:?}");
        if let Ok(health) = parsed {
            assert_eq!(health.status, HealthStatus::Ok);
            assert_eq!(health.service, "open-gw");
            assert_eq!(health.mode, AppMode::Local);
            assert_eq!(health.database.journal_mode, "wal");
            assert!(health.database.foreign_keys);
            assert_eq!(health.database.schema_version, "2");
            assert!(health.database.applied_migrations >= 2);
        }
    }

    // GET /ready
    let ready_req = Request::builder()
        .uri("/ready")
        .header(header::HOST, "localhost:8080")
        .body(Body::empty());
    assert!(ready_req.is_ok());
    if let Ok(ready_req) = ready_req {
        let Ok(ready_resp) = router.clone().oneshot(ready_req).await;
        assert_eq!(ready_resp.status(), StatusCode::OK);
        assert!(ready_resp.headers().contains_key(REQUEST_ID_HEADER));
    }

    // Unknown route -> 404 JSON ErrorEnvelope
    let not_found_req = Request::builder()
        .uri("/does-not-exist")
        .header(header::HOST, "127.0.0.1:8080")
        .header(REQUEST_ID_HEADER, "req-404-test")
        .body(Body::empty());
    assert!(not_found_req.is_ok());
    if let Ok(not_found_req) = not_found_req {
        let Ok(not_found_resp) = router.clone().oneshot(not_found_req).await;
        assert_eq!(not_found_resp.status(), StatusCode::NOT_FOUND);
        let body = not_found_resp
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes());
        assert!(body.is_ok());
        if let Ok(body) = body {
            let envelope: Result<ErrorEnvelope, _> = serde_json::from_slice(&body);
            assert!(envelope.is_ok());
            if let Ok(envelope) = envelope {
                assert_eq!(envelope.error.code, "not_found");
                assert_eq!(envelope.error.error_type, "validation_error");
                assert_eq!(envelope.error.request_id, "req-404-test");
            }
        }
    }

    // Wrong HTTP method -> 405 JSON ErrorEnvelope (Fixes Audit F-06)
    let method_req = Request::builder()
        .method(Method::POST)
        .uri("/health")
        .header(header::HOST, "127.0.0.1:8080")
        .header(REQUEST_ID_HEADER, "req-405-test")
        .body(Body::empty());
    assert!(method_req.is_ok());
    if let Ok(method_req) = method_req {
        let Ok(method_resp) = router.clone().oneshot(method_req).await;
        assert_eq!(method_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
        let body = method_resp
            .into_body()
            .collect()
            .await
            .map(|c| c.to_bytes());
        assert!(body.is_ok());
        if let Ok(body) = body {
            let envelope: Result<ErrorEnvelope, _> = serde_json::from_slice(&body);
            assert!(envelope.is_ok());
            if let Ok(envelope) = envelope {
                assert_eq!(envelope.error.code, "method_not_allowed");
                assert_eq!(envelope.error.request_id, "req-405-test");
            }
        }
    }

    // Closed DB pool -> 503 Service Unavailable JSON ErrorEnvelope on /health and /ready (Audit F-09)
    db.close().await;
    for uri in ["/health", "/ready"] {
        let req = Request::builder()
            .uri(uri)
            .header(header::HOST, "127.0.0.1:8080")
            .body(Body::empty());
        assert!(req.is_ok());
        if let Ok(req) = req {
            let Ok(resp) = router.clone().oneshot(req).await;
            assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body = resp.into_body().collect().await.map(|c| c.to_bytes());
            assert!(body.is_ok());
            if let Ok(body) = body {
                let envelope: Result<ErrorEnvelope, _> = serde_json::from_slice(&body);
                assert!(envelope.is_ok());
                if let Ok(envelope) = envelope {
                    assert_eq!(envelope.error.error_type, "database_error");
                }
            }
        }
    }
}

#[tokio::test]
async fn tcp_server_serves_health_and_shuts_down_gracefully() {
    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else {
        return;
    };

    let db = Database::connect_and_migrate(&test_storage(&tmp)).await;
    assert!(db.is_ok());
    let Ok(db) = db else {
        return;
    };

    let listener = TcpListener::bind("127.0.0.1:0").await;
    assert!(listener.is_ok());
    let Ok(listener) = listener else {
        return;
    };
    let addr = listener.local_addr().ok();
    assert!(addr.is_some());
    let Some(addr) = addr else {
        return;
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let state = AppState::new(db, AppMode::Local);

    let server_task = tokio::spawn(async move {
        serve_with_shutdown(listener, state, Duration::from_secs(5), async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    let stream = TcpStream::connect(addr).await;
    assert!(stream.is_ok());
    if let Ok(mut stream) = stream {
        let req_bytes =
            format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        let write_res = stream.write_all(req_bytes.as_bytes()).await;
        assert!(write_res.is_ok());

        let mut response_text = String::new();
        let read_res = stream.read_to_string(&mut response_text).await;
        assert!(read_res.is_ok());
        assert!(
            response_text.starts_with("HTTP/1.1 200 OK"),
            "unexpected HTTP response: {response_text}"
        );
        assert!(response_text.contains("\"status\":\"ok\""));
        assert!(response_text.contains("\"service\":\"open-gw\""));
    }

    let _ = shutdown_tx.send(());
    let joined = tokio::time::timeout(Duration::from_secs(5), server_task).await;
    assert!(joined.is_ok(), "server did not shut down within timeout");
    if let Ok(Ok(serve_res)) = joined {
        assert!(
            serve_res.is_ok(),
            "server returned error on shutdown: {serve_res:?}"
        );
    }
}

#[tokio::test]
async fn doctor_is_non_mutating_and_checks_permissions_ports_and_server_mode() {
    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else {
        return;
    };

    let env = MapEnv::default();

    // 1. Uninitialized directory: doctor must NOT create data_dir or open.db (Fixes Audit F-04).
    let fresh_dir = tmp.path().join("fresh-not-created");
    let uninit_report = run_doctor(
        None,
        &env,
        ConfigOverrides {
            mode: Some(AppMode::Local),
            bind: Some("127.0.0.1:0".to_owned()),
            data_dir: Some(fresh_dir.clone()),
        },
    )
    .await;
    assert!(uninit_report.ok);
    assert!(!fresh_dir.exists(), "doctor must not mutate filesystem");

    // 2. Properly initialized setup passes all checks cleanly.
    let init_dir = tmp.path().join("initialized");
    let cfg = StorageConfig {
        data_dir: init_dir.clone(),
        database_path: None,
        max_connections: 4,
        busy_timeout_ms: 5_000,
    };
    let db = Database::connect_and_migrate(&cfg).await;
    assert!(db.is_ok());
    let Ok(db) = db else {
        return;
    };
    let ring = generate_master_key_file(&init_dir.join("master.key"));
    assert!(ring.is_ok());
    let Ok(ring) = ring else {
        return;
    };
    let setup = IdentityService::bootstrap_setup(
        &db,
        &ring,
        SetupRequest {
            username: "admin".to_owned(),
            email: None,
            workspace_name: "Default".to_owned(),
            project_name: "Default".to_owned(),
        },
        "admin-strong-password-999",
    )
    .await;
    assert!(setup.is_ok());
    db.close().await;

    // Bind a listener to verify AddrInUse produces Warn instead of Fail (Fixes Audit F-04).
    let busy_listener = TcpListener::bind("127.0.0.1:0").await;
    assert!(busy_listener.is_ok());
    let Ok(busy_listener) = busy_listener else {
        return;
    };
    let busy_addr = busy_listener.local_addr().ok();
    assert!(busy_addr.is_some());
    let Some(busy_addr) = busy_addr else {
        return;
    };

    let live_report = run_doctor(
        None,
        &env,
        ConfigOverrides {
            mode: Some(AppMode::Local),
            bind: Some(busy_addr.to_string()),
            data_dir: Some(init_dir.clone()),
        },
    )
    .await;
    assert!(live_report.ok);
    assert!(
        live_report
            .checks
            .iter()
            .any(|c| c.name == "sqlite" && c.status == CheckStatus::Pass)
    );
    assert!(
        live_report
            .checks
            .iter()
            .any(|c| c.name == "admin_account" && c.status == CheckStatus::Pass)
    );
    assert!(
        live_report
            .checks
            .iter()
            .any(|c| c.name == "master_key" && c.status == CheckStatus::Pass)
    );
    assert!(
        live_report
            .checks
            .iter()
            .any(|c| c.name == "network_bind" && c.status == CheckStatus::Warn)
    );
    drop(busy_listener);

    // 3. Unix 0750 group-permissive data_dir triggers Warn (Fixes Audit F-05),
    //    and 0644 master.key triggers Fail.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(
            std::fs::set_permissions(&init_dir, std::fs::Permissions::from_mode(0o750)).is_ok()
        );
        assert!(
            std::fs::set_permissions(
                init_dir.join("master.key"),
                std::fs::Permissions::from_mode(0o644)
            )
            .is_ok()
        );

        let perm_report = run_doctor(
            None,
            &env,
            ConfigOverrides {
                mode: Some(AppMode::Local),
                bind: Some("127.0.0.1:0".to_owned()),
                data_dir: Some(init_dir.clone()),
            },
        )
        .await;
        assert!(!perm_report.ok);
        assert!(
            perm_report
                .checks
                .iter()
                .any(|c| c.name == "data_dir" && c.status == CheckStatus::Warn)
        );
        assert!(
            perm_report
                .checks
                .iter()
                .any(|c| c.name == "master_key" && c.status == CheckStatus::Fail)
        );
    }

    // 4. Invalid config: Local Mode with public bind must fail doctor.
    let bad_report = run_doctor(
        None,
        &env,
        ConfigOverrides {
            mode: Some(AppMode::Local),
            bind: Some("0.0.0.0:8080".to_owned()),
            data_dir: Some(init_dir),
        },
    )
    .await;
    assert!(!bad_report.ok);
    assert!(
        bad_report
            .checks
            .iter()
            .any(|c| c.name == "config" && c.status == CheckStatus::Fail)
    );
}

#[test]
fn cli_binary_supports_setup_keys_rotation_doctor_and_rejects_invalid_config() {
    let bin = env!("CARGO_BIN_EXE_open-gw");

    // --version & --help
    let version_out = Command::new(bin).arg("--version").output();
    assert!(version_out.is_ok());
    if let Ok(out) = version_out {
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("open-gw"));
    }

    let help_out = Command::new(bin).arg("--help").output();
    assert!(help_out.is_ok());
    if let Ok(out) = help_out {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("setup"));
        assert!(stdout.contains("serve"));
        assert!(stdout.contains("doctor"));
        assert!(stdout.contains("keys"));
    }

    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else {
        return;
    };
    let data_dir = tmp.path().join("cli-open-data");

    // Run `open-gw setup --password-stdin`
    let child = Command::new(bin)
        .args([
            "setup",
            "--password-stdin",
            "--username",
            "rootadmin",
            "--data-dir",
        ])
        .arg(&data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    assert!(child.is_ok());
    if let Ok(mut child) = child {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(stdin, "strong-cli-password-2026");
        }
        let output = child.wait_with_output();
        assert!(output.is_ok());
        if let Ok(out) = output {
            assert!(
                out.status.success(),
                "setup failed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("OPEN setup completed successfully"));
            assert!(!stdout.contains("strong-cli-password-2026"));
        }
    }

    // Run `open-gw doctor --json` -> healthy with all checks passing
    let doctor_out = Command::new(bin)
        .args(["doctor", "--json", "--bind", "127.0.0.1:0", "--data-dir"])
        .arg(&data_dir)
        .output();
    assert!(doctor_out.is_ok());
    if let Ok(out) = doctor_out {
        assert!(
            out.status.success(),
            "doctor failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("\"ok\": true"));
    }

    // Create, list (no secret leaked), revoke API key
    let create_key = Command::new(bin)
        .args(["keys", "create", "--name", "cli-app", "--data-dir"])
        .arg(&data_dir)
        .output();
    assert!(create_key.is_ok());
    let mut created_lookup = String::new();
    let mut created_secret = String::new();
    if let Ok(out) = create_key {
        assert!(
            out.status.success(),
            "keys create failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if let Some(rest) = line.trim().strip_prefix("Lookup ID:") {
                created_lookup = rest.trim().to_owned();
            }
            if let Some(rest) = line.trim().strip_prefix("API Key:") {
                created_secret = rest.trim().to_owned();
            }
        }
        assert!(created_secret.starts_with("sk-open-"));
        assert!(!created_lookup.is_empty());
    }

    let list_keys = Command::new(bin)
        .args(["keys", "list", "--data-dir"])
        .arg(&data_dir)
        .output();
    assert!(list_keys.is_ok());
    if let Ok(out) = list_keys {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains(&created_lookup));
        assert!(!stdout.contains(&created_secret));
    }

    let revoke_key = Command::new(bin)
        .args(["keys", "revoke", &created_lookup, "--yes", "--data-dir"])
        .arg(&data_dir)
        .output();
    assert!(revoke_key.is_ok());
    if let Ok(out) = revoke_key {
        assert!(out.status.success());
    }

    // Rotate master key and verify canary still decrypts
    let rotate = Command::new(bin)
        .args(["keys", "rotate-master", "--yes", "--data-dir"])
        .arg(&data_dir)
        .output();
    assert!(rotate.is_ok());
    if let Ok(out) = rotate {
        assert!(
            out.status.success(),
            "rotate-master failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("v1 -> v2"));
        assert!(stdout.contains("1 secret record(s) re-encrypted"));
    }

    // Invalid config rejected
    let bad_serve = Command::new(bin)
        .args(["serve", "--mode", "local", "--bind", "0.0.0.0:8080"])
        .output();
    assert!(bad_serve.is_ok());
    if let Ok(out) = bad_serve {
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("local mode only permits loopback"));
    }
}
