use std::process::Command;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use open_config::{ConfigOverrides, MapEnv, StorageConfig};
use open_core::{AppMode, ErrorEnvelope, HealthResponse, HealthStatus};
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
async fn health_and_ready_endpoints_return_valid_payload_and_request_id() {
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

    // GET /health with custom request ID
    let req = Request::builder()
        .uri("/health")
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
            assert_eq!(health.database.schema_version, "1");
            assert!(health.database.applied_migrations >= 1);
        }
    }

    // GET /ready
    let ready_req = Request::builder().uri("/ready").body(Body::empty());
    assert!(ready_req.is_ok());
    if let Ok(ready_req) = ready_req {
        let Ok(ready_resp) = router.clone().oneshot(ready_req).await;
        assert_eq!(ready_resp.status(), StatusCode::OK);
        assert!(ready_resp.headers().contains_key(REQUEST_ID_HEADER));
    }

    // Unknown route returns standardized ErrorEnvelope
    let not_found_req = Request::builder()
        .uri("/does-not-exist")
        .header(REQUEST_ID_HEADER, "req-404-test")
        .body(Body::empty());
    assert!(not_found_req.is_ok());
    if let Ok(not_found_req) = not_found_req {
        let Ok(not_found_resp) = router.oneshot(not_found_req).await;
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

    db.close().await;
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

    // Send an actual HTTP/1.1 GET /health request over loopback TCP.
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

    // Trigger graceful shutdown and confirm server exits cleanly.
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
async fn doctor_passes_on_healthy_local_setup_and_fails_on_invalid_config() {
    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    let Some(tmp) = tmp else {
        return;
    };

    let env = MapEnv::default();
    let healthy_overrides = ConfigOverrides {
        mode: Some(AppMode::Local),
        bind: Some("127.0.0.1:0".to_owned()),
        data_dir: Some(tmp.path().join("data")),
    };

    let report = run_doctor(None, &env, healthy_overrides).await;
    assert!(
        report.ok,
        "expected healthy doctor report, got:\n{}",
        report.format_human()
    );
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "sqlite" && c.status == CheckStatus::Pass)
    );

    // Invalid config: Local Mode with public bind must fail doctor.
    let invalid_overrides = ConfigOverrides {
        mode: Some(AppMode::Local),
        bind: Some("0.0.0.0:8080".to_owned()),
        data_dir: Some(tmp.path().join("data")),
    };
    let bad_report = run_doctor(None, &env, invalid_overrides).await;
    assert!(!bad_report.ok);
    assert!(
        bad_report
            .checks
            .iter()
            .any(|c| c.name == "config" && c.status == CheckStatus::Fail)
    );
}

#[test]
fn cli_binary_supports_version_help_doctor_and_rejects_invalid_config() {
    let bin = env!("CARGO_BIN_EXE_open-gw");

    // --version
    let version_out = Command::new(bin).arg("--version").output();
    assert!(version_out.is_ok());
    if let Ok(out) = version_out {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("open-gw"),
            "expected binary name in --version output, got: {stdout}"
        );
    }

    // --help
    let help_out = Command::new(bin).arg("--help").output();
    assert!(help_out.is_ok());
    if let Ok(out) = help_out {
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("serve"));
        assert!(stdout.contains("doctor"));
    }

    // doctor --json against isolated temporary data dir
    let tmp = TempDir::new().ok();
    assert!(tmp.is_some());
    if let Some(tmp) = tmp {
        let doctor_out = Command::new(bin)
            .args(["doctor", "--json", "--bind", "127.0.0.1:0", "--data-dir"])
            .arg(tmp.path().join("open-data"))
            .output();
        assert!(doctor_out.is_ok());
        if let Ok(out) = doctor_out {
            assert!(
                out.status.success(),
                "doctor failed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains("\"ok\": true"));
        }
    }

    // Invalid config returns non-zero exit code with actionable stderr message
    let bad_serve = Command::new(bin)
        .args(["serve", "--mode", "local", "--bind", "0.0.0.0:8080"])
        .output();
    assert!(bad_serve.is_ok());
    if let Ok(out) = bad_serve {
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("local mode only permits loopback"),
            "expected actionable error message, got: {stderr}"
        );
    }
}
