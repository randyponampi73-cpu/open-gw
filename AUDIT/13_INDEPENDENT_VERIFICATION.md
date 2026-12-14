# OPEN-GW — Independent Post-Fix Verification Report

- **Target Repository:** `/home/antigravity/open` (`randyponampi73-cpu/open-gw`, branch `main`)
- **Verified Commit:** `a5e5c91f6e3cef80ca08fbde3e723e8d222a5d06` (`feat(m1): initialize OPEN foundation workspace, config, SQLite storage, and open-gw CLI`)
- **Verification Date (UTC):** `2026-12-14`
- **Rust Toolchain Verified:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`
- **Patches Applied During Audit:** **None** (strict read-only independent audit; no silent fixes were made to source code, tests, migrations, or docs).

---

## Executive Verdict

- **Overall Verification Status:** **`CONDITIONAL PASS`** *(strictly scoped to Milestone 1 — Foundation)*
- **Production Deployment Readiness:** **`FAIL` (NOT READY FOR PRODUCTION)**

### Rationale
1. All automated build, lint, test, migration, offline SQLx, license, advisory, and secret checks pass on commit `a5e5c91` (`cargo fmt`, `cargo check`, `cargo clippy -- -D warnings`, `cargo test` 20/20, `cargo deny check`, `cargo audit` 0 vulnerabilities / 0 warnings).
2. However, this independent audit identified **1 production-readiness blocker** (expected M1 scope gap: no authentication, authorization, tenant isolation enforcement, secret encryption/management, Host/Origin/CSRF guard, rate limiting, body limits, security headers, or audit logs), **1 high-severity logic/isolation bug** (`ConfigLoader::load` reading host `SystemEnv` instead of injected `EnvSource`), **5 medium-severity implementation/operational defects**, and **2 low-severity doc/test gaps**.
3. Per policy, this codebase **must not** be declared production-ready until authentication, authorization, tenant isolation, secret management, and operational security controls (M2+) are implemented and verified.

---

## Summary of 12 Verification Tasks

| # | Audit Task | Result | Key Evidence |
| --- | --- | --- | --- |
| 1 | Git diff seluruh perubahan | **PASS** | Single root commit `a5e5c91`, 34 files added (`5,589` insertions), `git diff origin/main..HEAD` empty, working tree clean prior to this report. |
| 2 | File terhapus tanpa alasan | **PASS** | `git log --diff-filter=D --summary` returned 0 deleted files. |
| 3 | Dependency & `Cargo.lock` | **WARN** | 219 lockfile crates, 0 advisories, Apache-2.0 compatible licenses. **Defect:** `Cargo.toml:13` claims `rust-version = "1.88"`, but `sqlx@0.9.1` requires `1.94.0` and `uuid@1.29.3` requires `1.89.0` (see `F-03`). 3 non-fatal upstream duplicate version warnings (`hashbrown`, `windows-link`, `windows-sys`). |
| 4 | Security regression & posture | **FAIL (Prod) / CONDITIONAL (M1)** | No regression introduced vs prior commit (root commit), `#![forbid(unsafe_code)]` active, Local Mode rejects `0.0.0.0`. **Blocker for production:** No auth, authz, tenant isolation, secret encryption, Host/Origin/CSRF guard (DNS rebinding probe succeeded with `200 OK`), security headers, rate limit, or audit log (`F-01`). `doctor` ignores group permission bits `0o070` (`F-05`). |
| 5 | Test strength & assertions | **PASS (with coverage gaps)** | 0 assertions deleted or weakened; all `if let Ok/Some` blocks are preceded by `assert!(is_ok()/is_some())`. Gaps exist for `503`, `405`, `doctor` error/warn branches, and several env vars (`F-09`). |
| 6 | `cargo fmt`, `check`, `test`, `clippy` | **PASS** | All 4 commands passed without `DATABASE_URL` or `SQLX_OFFLINE` set (20 passed, 0 failed, 0 clippy warnings). |
| 7 | Dependency security audit | **PASS** | `cargo audit`: 0 vulnerabilities, 0 warnings across 219 crates (1,645 advisories loaded). `cargo deny check`: `advisories ok, bans ok, licenses ok, sources ok`. |
| 8 | Migration on fresh DB | **PASS** | Fresh `/tmp/audit-fresh/open.db` created with `_sqlx_migrations` (v1 `init schema meta`, `success=1`), `schema_meta` (`app_name=OPEN`, `schema_version=1`), `journal_mode=wal`, `foreign_keys=true`, `PRAGMA integrity_check=ok`. |
| 9 | Migration on pre-populated DB | **PASS** | Pre-populated `/tmp/audit-existing/open.db` preserved `existing_records` (`keep-me-intact`, `second-row`), `schema_meta.custom_key`, and pre-existing `schema_meta.app_name = PRE_EXISTING_VALUE` across repeated runs; `integrity_check=ok`. |
| 10 | HTTP endpoints & error handling | **WARN** | `GET /health` (`200`), `GET /ready` (`200`), `GET /nonexistent` (`404` JSON `ErrorEnvelope` + `x-request-id`) work. **Defects:** `POST /health` returns empty non-JSON `405 Method Not Allowed`; `TraceLayer` wraps outside `request_id_middleware`; `ctrl_c` error branch shuts down immediately (`F-06`). |
| 11 | No secrets in code/logs/config | **PASS** | Regex scan across all tracked files returned 0 matches; HTTP error envelopes and startup/shutdown logs expose no secrets or internal DB paths. |
| 12 | Documentation vs actual code | **WARN** | Most CLI/config docs match code. **Defect:** `docs/setup.md:97` (`cargo sqlx prepare --check --workspace`) fails verbatim without `DATABASE_URL` (`exit 1`), and env table omits `RUST_LOG` and `OPEN_MASTER_KEY` (`F-08`). |

---

## Detailed Findings

### F-01 — Missing Production Security Controls (Production Blocker — M1 Scope)
- **Severity:** Critical *(for production deployment)* / Expected *(for M1 Foundation per PRD Section 18)*
- **File & Lines:**
  - `apps/open-server/src/http.rs:38-46` (router middleware stack)
  - `apps/open-server/src/main.rs:69-74` (Server Mode warning-only posture)
  - `migrations/0001_init_schema_meta.sql:1-12` (only `schema_meta` table exists)
- **Evidence:**
  - Live HTTP probe against running `open-gw serve --bind 127.0.0.1:18923`:
    ```text
    curl -sS -i -H "Host: evil.attacker.example" http://127.0.0.1:18923/health
    HTTP/1.1 200 OK
    content-type: application/json
    x-request-id: 79dcaee1-0112-4114-a84e-cb123e980508
    ```
  - No authentication middleware, session/API key verifier, RBAC/workspace isolation tables or queries, AEAD secret encryption, master key loader, rate limiter, body size limit, request timeout, CORS policy, security response headers (`X-Content-Type-Options`, `Cache-Control: no-store`), or `audit_logs` exist yet.
- **Impact:** The current binary cannot protect any user data, API keys, provider credentials, or multi-tenant workspace boundaries, and Local Mode does not yet mitigate DNS rebinding (PRD Section 7.4). It is **not ready for production deployment**.
- **Recommendation:** Implement Milestone 2 (Identity & Security) in full before enabling any stateful endpoints, admin routes, or provider credentials: Argon2id admin setup, hashed session cookies + CSRF, `sk-open-<lookup_id>_<secret>` SHA-256 constant-time API key auth, Local Mode `Host`/`Origin` allowlist guard, AEAD secret encryption + master key rotation, rate/body/timeout limits, security headers, and `audit_logs`.

---

### F-02 — `ConfigLoader::load` Leaks Host `SystemEnv` Instead of Using Injected `EnvSource`
- **Severity:** High
- **File & Lines:**
  - `crates/open-config/src/model.rs:142` (`StorageConfig::default()`)
  - `crates/open-config/src/model.rs:309` (`let mut config = OpenConfig::default();`)
  - `crates/open-config/src/model.rs:320` (`let candidate = default_config_file_path();`)
- **Evidence:**
  - `ConfigLoader::load` accepts `env: &impl EnvSource` (line 306), documented at lines 273–274 as *"so config loading is deterministic and 100% safe to test without mutating process-global state"*.
  - However, line 309 calls `OpenConfig::default()` → `StorageConfig::default()` → `default_data_dir()` → `default_data_dir_from_env(&SystemEnv)`, and line 320 calls `default_config_file_path()` → `default_config_file_path_from_env(&SystemEnv)`.
- **Impact:** Even when callers or tests pass an isolated `MapEnv`, `ConfigLoader::load` silently reads the host process's real `HOME`, `XDG_DATA_HOME`, and `XDG_CONFIG_HOME`, and will auto-load the host user's `~/.config/open/config.toml` if one exists. This breaks test isolation and can cause false test failures or unexpected config loading on developer machines that have a personal OPEN config installed.
- **Recommendation:** Initialize `config.storage.data_dir = default_data_dir_from_env(env)` and resolve the optional default config file via `default_config_file_path_from_env(env)` inside `ConfigLoader::load`. Add a unit test verifying `MapEnv` overrides `XDG_DATA_HOME`/`XDG_CONFIG_HOME` without touching host env.

---

### F-03 — Declared Workspace MSRV (`rust-version = "1.88"`) Contradicts Dependency MSRVs (`1.94.0`)
- **Severity:** Medium
- **File & Lines:**
  - `Cargo.toml:13` (`rust-version = "1.88"`)
  - `rust-toolchain.toml:2` (`channel = "1.100.0"`)
- **Evidence:**
  - Output of `cargo metadata --format-version 1 | jq -r '.packages[] | select(.rust_version != null) | "\(.rust_version)\t\(.name)@\(.version)"' | sort -V | tail -n 15`:
    ```text
    1.88    open-server@0.1.0-alpha.1
    1.88    open-storage@0.1.0-alpha.1
    1.88.0  time@0.3.55
    1.89.0  uuid@1.29.3
    1.94.0  sqlx@0.9.1
    1.94.0  sqlx-core@0.9.1
    1.94.0  sqlx-sqlite@0.9.1
    1.94.0  sqlx-macros@0.9.1
    ```
- **Impact:** Downstream contributors or packagers relying on `Cargo.toml`'s `rust-version = "1.88"` will fail to compile on Rust `1.88`–`1.93`.
- **Recommendation:** Update `Cargo.toml:13` to `rust-version = "1.94"` (or `"1.100"` to match `rust-toolchain.toml`) and verify MSRV in CI whenever dependencies are updated.

---

### F-04 — `open-gw doctor` Mutates Filesystem/Database, Uses PID-Only Probe File, and Fails While Server Is Running
- **Severity:** Medium
- **File & Lines:**
  - `apps/open-server/src/doctor.rs:165` (`std::fs::create_dir_all(data_dir)`)
  - `apps/open-server/src/doctor.rs:187-194` (`.open-doctor-probe-{pid}`)
  - `apps/open-server/src/doctor.rs:244` (`Database::connect_and_migrate(&config.storage)`)
  - `apps/open-server/src/doctor.rs:328-352` (`TcpListener::bind(config.server.bind)`)
- **Evidence:**
  - Live execution while `open-gw serve --bind 127.0.0.1:18923 --data-dir /tmp/audit-http` was actively running:
    ```text
    [FAIL] network_bind: cannot bind to 127.0.0.1:18923: Address already in use (os error 98)
           hint: Stop the conflicting process or specify another port with --bind / OPEN_BIND.
    Overall status: UNHEALTHY (one or more critical checks failed)
    DOCTOR_EXIT=1
    ```
  - Calling `run_doctor` also creates `data_dir`, creates `open.db` if absent, and executes schema migrations automatically. Concurrent calls in the same process sharing `data_dir` collide on `.open-doctor-probe-{pid}` because `create_new(true)` fails with `AlreadyExists`.
- **Impact:**
  1. Operators running `open-gw doctor` against a healthy running daemon receive `UNHEALTHY` (exit code `1`), breaking monitoring/runbook expectations.
  2. A diagnostic command silently applying DB migrations can violate change-control expectations in Server Mode.
  3. Same-process concurrent calls (e.g., parallel tests) can race on `.open-doctor-probe-{pid}`.
- **Recommendation:**
  - Use a unique probe filename (e.g., UUID v4 suffix or `tempfile::NamedTempFile::new_in(data_dir)`).
  - In `check_sqlite`, prefer read-only inspection (or require an explicit `--init`/`setup` step rather than running migrations inside `doctor`), reporting pending migrations as `[WARN]`/`[FAIL]` instead of mutating silently.
  - In `check_bind_addr`, distinguish whether an `open-gw` instance is already responding on that address or report `Address already in use` as contextual `[WARN]`/`[INFO]` when running diagnostics against a live instance.

---

### F-05 — Unix `data_dir` Permission Check Ignores Group Bits (`0o070`)
- **Severity:** Medium
- **File & Lines:**
  - `apps/open-server/src/doctor.rs:213-228`
- **Evidence:**
  ```rust
  let mode = meta.permissions().mode() & 0o777;
  if mode & 0o007 != 0 {
      ...
      hint: Some(format!("Restrict permissions with `chmod 700 {}`...", data_dir.display())),
  }
  ```
- **Impact:** A `data_dir` with permissions `0770` or `0750` (group-readable/writable on multi-user Linux servers) passes `open-gw doctor` with `[PASS]` even though the security intent and hint specify `0700` (owner-only). This becomes security-relevant in M2+ when SQLite stores encrypted secrets/sessions and master key files reside alongside local state.
- **Recommendation:** Change the bitmask check at `apps/open-server/src/doctor.rs:214` from `mode & 0o007 != 0` to `mode & 0o077 != 0` and add a Unix unit test covering `0750` and `0755`.

---

### F-06 — HTTP Error Envelope Gap on `405`, Middleware Ordering, and `ctrl_c` Handler Failure Behavior
- **Severity:** Medium
- **File & Lines:**
  - `apps/open-server/src/http.rs:38-46` (router routes & layer order)
  - `apps/open-server/src/http.rs:149-153` (fallback only handles 404)
  - `apps/open-server/src/http.rs:191-196` (`ctrl_c` signal future)
- **Evidence:**
  1. Live probe `curl -sS -i -X POST http://127.0.0.1:18923/health`:
     ```text
     HTTP/1.1 405 Method Not Allowed
     x-request-id: 6e42b8bd-1796-45b8-a633-fc51a6d842f0
     allow: GET,HEAD
     content-length: 0
     ```
     Body is empty instead of PRD Section 12's `{ "error": { "message", "type", "code", "request_id" } }`.
  2. Lines 43–44 apply `.layer(middleware::from_fn(request_id_middleware))` BEFORE `.layer(TraceLayer::new_for_http())`. Because Axum layers wrap outside-in, `TraceLayer` executes before `request_id_middleware`, so the tracing span does not include the generated `x-request-id`.
  3. Lines 192–196: if `tokio::signal::ctrl_c().await` returns `Err(err)`, the `ctrl_c` future immediately completes and triggers `tokio::select!` shutdown (unlike `SIGTERM` at line 206, which calls `std::future::pending::<()>().await`).
- **Impact:** API clients receive inconsistent non-JSON bodies on wrong HTTP methods; server request logs lack correlation to generated `x-request-id` values; non-interactive environments where Ctrl+C registration fails would immediately exit instead of continuing to serve until `SIGTERM`.
- **Recommendation:**
  - Add `.method_not_allowed_fallback(method_not_allowed_handler)` returning `405` with standardized JSON `ErrorEnvelope` (`code = "method_not_allowed"`).
  - Place `request_id_middleware` outside `TraceLayer` (and attach `request_id` in `TraceLayer::make_span_with`), ensuring sensitive headers like `Authorization` and `Cookie` are explicitly excluded/redacted.
  - Add `std::future::pending::<()>().await;` inside the `Err(err)` branch of `ctrl_c` at line 195.

---

### F-07 — Empty `storage.database_path = ""` Bypasses Validation & Blocking I/O in `async fn`
- **Severity:** Medium
- **File & Lines:**
  - `crates/open-config/src/model.rs:153-159`, `236-246`, `436-438`
  - `crates/open-storage/src/db.rs:36`, `186-209`
  - `apps/open-server/src/doctor.rs:115`, `121`, `165`, `329`
- **Evidence:**
  - If TOML sets `storage.database_path = ""` (empty string), `apply_partial` sets `Some(PathBuf::from(""))`. `resolved_database_path()` joins `""` onto `data_dir`, returning `data_dir` itself. If `data_dir` does not yet exist, `db_path.exists() && db_path.is_dir()` at line 237 is `false`, so `validate()` returns `Ok(())`, deferring failure until SQLite connection.
  - `Database::connect_and_migrate` (`async fn`) calls blocking `std::fs::create_dir_all` / `set_permissions` directly on the Tokio runtime; `run_doctor` (`async fn`) calls blocking `std::fs::*` and `std::net::TcpListener::bind`.
- **Impact:** Actionable config validation is bypassed for empty `database_path`; blocking calls in `async fn` are low-risk during single-shot startup/CLI, but contravene PRD Section 15/19.2 (*"Tidak memblokir runtime Tokio"*) if reused from async server tasks.
- **Recommendation:** Reject empty `storage.database_path` explicitly in `OpenConfig::validate()`, and use `tokio::fs` / `tokio::net::TcpListener` (or `tokio::task::spawn_blocking`) for filesystem and bind checks inside async functions.

---

### F-08 — Documentation Drift in `docs/setup.md`
- **Severity:** Low
- **File & Lines:**
  - `docs/setup.md:97` (`cargo sqlx prepare --check --workspace`)
  - `docs/setup.md:75-86` (Environment Variables table)
- **Evidence:**
  - Running the documented command verbatim without `DATABASE_URL`:
    ```text
    $ unset DATABASE_URL && cargo sqlx prepare --check --workspace
    error: `--database-url` or `DATABASE_URL` must be set
    (exit code 1)
    ```
  - Environment table at lines 75–86 omits `RUST_LOG` (honored in `apps/open-server/src/logging.rs:15`) and `OPEN_MASTER_KEY` (inspected in `apps/open-server/src/doctor.rs:356`).
- **Impact:** Developers following `docs/setup.md` verbatim hit an immediate failure on step `cargo sqlx prepare --check --workspace` and lack documentation for `RUST_LOG` / `OPEN_MASTER_KEY`.
- **Recommendation:** Update `docs/setup.md:97` to show preparing a temporary migrated SQLite DB and passing `DATABASE_URL=sqlite://... cargo sqlx prepare --check --workspace`, and document `RUST_LOG` and `OPEN_MASTER_KEY` in the Environment Variables table.

---

### F-09 — Test Coverage Gaps on Error/Degraded Paths
- **Severity:** Low
- **File & Lines:**
  - `apps/open-server/src/http.rs:82-95`, `115-145` (`503 Service Unavailable` paths untested)
  - `apps/open-server/src/doctor.rs:137-149`, `214-228`, `287-312`, `342-350`, `366-375` (warning/failure paths untested)
  - `crates/open-config/src/model.rs:314-326`, `488-541`, `578-656` (`OPEN_CONFIG`, `OPEN_DATABASE_PATH`, `OPEN_SHUTDOWN_TIMEOUT_SECS`, `OPEN_DATABASE_BUSY_TIMEOUT_MS`, `OPEN_LOG_FORMAT`, default XDG path resolution untested)
- **Evidence:**
  - All 20 existing tests pass and retain intact assertions (no weakened or deleted assertions found; every `if let Ok/Some` is guarded by a prior `assert!(is_ok()/is_some())`).
  - However, error branches for `/health` and `/ready` (`503` when DB pool is closed/unhealthy), `405`, `doctor` port-conflict/corrupt-DB/permissive-dir/Server-Mode warnings, and several config env vars lack automated tests.
- **Impact:** Regressions in unhealthy-state handling or diagnostic failure reporting could go undetected in CI.
- **Recommendation:** Add unit/integration tests covering closed-DB `503` responses on `/health` & `/ready`, `405` JSON envelopes, `doctor` failure/warning modes (occupied port, corrupt SQLite file, `0755`/`0750` data_dir, Server Mode public bind), and remaining `OPEN_*` + XDG env resolution tests.

---

## Raw Verification Outputs (Re-Executed Independently)

### 1. Toolchain Checks (`DATABASE_URL` and `SQLX_OFFLINE` unset)
```text
$ cargo fmt --all -- --check
FMT: PASS (exit 0)

$ cargo check --workspace
Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.93s
CHECK: PASS (exit 0)

$ cargo clippy --workspace --all-targets -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s) in 3.19s
CLIPPY: PASS (exit 0)

$ cargo test --workspace
- open-config: 8 passed; 0 failed
- open-core:   6 passed; 0 failed
- open-server (foundation_integration): 4 passed; 0 failed
- open-storage: 2 passed; 0 failed
- doc-tests: 0 failed
TEST: PASS (20 passed, 0 failed, exit 0)
```

### 2. Dependency & License Security Audits
```text
$ cargo deny check
advisories ok, bans ok, licenses ok, sources ok
(3 non-fatal duplicate version warnings: hashbrown 0.16.1/0.17.2, windows-link 0.2.1/0.101.0, windows-sys 0.61.2/0.101.0)

$ cargo audit
Fetching advisory database from `https://github.com/RustSec/advisory-db.git`
Loaded 1645 security advisories (from /opt/cargo/advisory-db)
Scanning Cargo.lock for vulnerabilities (219 crate dependencies)
(0 vulnerabilities, 0 warnings, exit 0)
```

### 3. Database Migration Verification (Fresh & Pre-Populated)
```text
Fresh DB (/tmp/audit-fresh/open.db):
  tables: [('_sqlx_migrations',), ('schema_meta',)]
  schema_meta: [('app_name', 'OPEN'), ('schema_version', '1')]
  _sqlx_migrations: [(1, 'init schema meta', 1)]
  journal_mode: ('wal',)
  integrity_check: [('ok',)]

Pre-populated DB (/tmp/audit-existing/open.db, after 2 consecutive runs):
  existing_records: [(1, 'keep-me-intact'), (2, 'second-row')]
  schema_meta: [('app_name', 'PRE_EXISTING_VALUE'), ('custom_key', 'custom_val'), ('schema_version', '1')]
  _sqlx_migrations: [(1, 'init schema meta', 1)]
  integrity_check: [('ok',)]
```

### 4. Secret Scan
```text
$ rg -n -i --hidden --glob '!.git' --glob '!Cargo.lock' \
  '(sk-open-|sk-[a-zA-Z0-9]{16,}|ghp_|gho_|AKIA[0-9A-Z]{16}|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|bearer [a-zA-Z0-9._-]{10,}|password\s*[:=]\s*["'\''][^"'\'']+)' .
NO_SECRET_MATCHES
```

---

## Patch Log
- **No code patches were applied during this independent verification.** All findings (`F-01` through `F-09`) remain open and documented for explicit review and tracked remediation before or alongside Milestone 2.

---

## Post-Remediation & Milestone 2 Addendum (2026-12-14)

Following explicit user approval (`"langsung masuk ke M2 sekaligus membereskan temuan ini"`), all findings `F-02`–`F-09` and the M2 security controls tracked in `F-01` were implemented and re-verified:

| Finding | Remediation Applied | Verification Result |
| --- | --- | --- |
| `F-01` | Implemented M2 crates (`open-security`, `open-identity`, `open-auth`), migration `0002_identity_security.sql`, AES-256-GCM master key encryption + rotation, Argon2id admin setup (`open-gw setup`), hashed `HttpOnly`/`SameSite=Strict` sessions + CSRF, `sk-open-<lookup_id>_<secret>` API keys, RBAC & workspace/project isolation, Local Mode `Host`/`Origin` DNS-rebinding guards, sliding-window rate limiter, body size limit, request timeout, security headers, sensitive header redaction, and `audit_logs`. | **RESOLVED (for M2 Identity & Security scope)** — Verified by 45 passing unit/integration/security tests (`security_m2_integration.rs` + `open-security` + `open-auth`). Note: full product still awaits M3–M8 (provider engine, `/v1/chat/completions`, conversations, routing, dashboard, backup/restore) before public v0.1 release. |
| `F-02` | `crates/open-config/src/model.rs`: `ConfigLoader::load` now uses `OpenConfig::default_for_env(env)` and `default_config_file_path_from_env(env)`. | **RESOLVED** — Verified by `config_loader_respects_injected_env_without_leaking_host_env`. |
| `F-03` | `Cargo.toml:13`: Updated `rust-version = "1.94"` matching `sqlx@0.9.1`. | **RESOLVED** — `cargo check --workspace` passes cleanly. |
| `F-04` | `crates/open-storage/src/db.rs` + `apps/open-server/src/doctor.rs`: Added non-mutating `Database::inspect_readonly`, UUID-suffixed writability probe, and contextual `[WARN]` on `AddrInUse`. | **RESOLVED** — Verified by `readonly_inspection_does_not_create_database` and `doctor_is_non_mutating_and_checks_permissions_ports_and_server_mode`. |
| `F-05` | `apps/open-server/src/doctor.rs:219`: Changed Unix bitmask check from `mode & 0o007 != 0` to `mode & 0o077 != 0`, plus strict `0600` master key file permission check. | **RESOLVED** — Verified on `0750` `data_dir` (`Warn`) and `0644` `master.key` (`Fail`). |
| `F-06` | `apps/open-server/src/http.rs` + `security_mw.rs`: Added `.method_not_allowed_fallback(method_not_allowed_handler)` (`405` JSON `ErrorEnvelope`), moved `request_id_middleware` outside `TraceLayer` + sensitive header redaction, and added `pending().await` in `ctrl_c` error branch. | **RESOLVED** — Verified by `health_ready_404_405_503_and_security_headers`. |
| `F-07` | `crates/open-config/src/model.rs`: Rejects empty `storage.database_path = ""`; `open-storage/src/db.rs` & `doctor.rs` switched to async `tokio::fs` and `tokio::net::TcpListener`. | **RESOLVED** — Verified by `rejects_empty_database_path_in_toml`. |
| `F-08` | `docs/setup.md`: Updated `cargo sqlx prepare --check --workspace` with `DATABASE_URL` setup steps and documented `RUST_LOG`, `OPEN_MASTER_KEY`, `OPEN_MASTER_KEY_FILE`, and all M2 security env vars. | **RESOLVED** — Verified live with `sqlx migrate run` + `DATABASE_URL=... cargo sqlx prepare --check --workspace`. |
| `F-09` | Added 25 new unit, integration, and security tests (total **45 passed, 0 failed**), covering `503`, `405`, `403` Host/Origin/CSRF, `413` body limit, `429` rate limit, cross-workspace isolation, `doctor` warn/fail paths, CLI `setup`/`keys`/`rotate-master`, and M1 → M2 DB upgrade migration. | **RESOLVED** — All 45 tests pass without `DATABASE_URL` set. |

### Post-M2 Verification Summary
- `cargo fmt --all -- --check`: **PASS**
- `cargo check --workspace` (offline `.sqlx/`): **PASS**
- `cargo clippy --workspace --all-targets -- -D warnings`: **PASS**
- `cargo test --workspace`: **PASS (45 passed, 0 failed, 0 ignored)**
- `cargo deny check`: **PASS (`advisories ok, bans ok, licenses ok, sources ok`)**
- `cargo audit`: **PASS (0 vulnerabilities, 0 warnings across 246 dependencies)**
- `DATABASE_URL=... cargo sqlx prepare --check --workspace`: **PASS**
- M1 → M2 upgrade migration on pre-populated SQLite DB: **PASS (`m1_custom` preserved, `schema_version = 2`, `migrations = 2/2`, `integrity_check = ok`)**
- **Updated Status:** **`PASS` for Milestone 2 (Identity & Security) & M1 Audit Remediation**; full gateway product readiness still depends on completing Milestones 3–8 (Provider Engine, Gateway `/v1/*`, Conversations, Routing, Dashboard MVP, Backup/Restore).
