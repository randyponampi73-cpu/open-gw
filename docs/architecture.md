# Architecture Overview (M1 Foundation)

OPEN is built as a modular Rust monolith organized as a Cargo workspace with strict unidirectional crate dependencies.

## Crate Dependency Graph

```text
apps/open-server (binary: open-gw)
  ├── crates/open-storage
  │     ├── crates/open-config
  │     │     └── crates/open-core
  │     └── crates/open-core
  ├── crates/open-config
  └── crates/open-core
```

Domain crates (`open-core`, `open-config`, `open-storage`) never depend on `open-server`.

## Responsibilities

- **`open-core`**:
  - Strongly-typed identifiers (`RequestId`, `WorkspaceId`, `ProjectId`).
  - Operating modes (`AppMode::Local`, `AppMode::Server`).
  - Canonical 15-category error taxonomy (`ErrorKind`) and sanitized HTTP error envelope (`ErrorEnvelope`).
  - Health response contracts (`HealthResponse`, `DatabaseHealth`, `HealthStatus`).
- **`open-config`**:
  - Layered configuration loader (defaults -> TOML -> environment -> CLI overrides).
  - Strict validation (`deny_unknown_fields`, loopback enforcement in Local Mode, bounded SQLite pool and timeout limits).
  - Dependency-injected `EnvSource` trait so tests run safely without mutating global environment variables.
- **`open-storage`**:
  - SQLite connection pool setup (`WAL`, `foreign_keys = ON`, `busy_timeout`, bounded `max_connections`).
  - Embedded SQLx migrator compiled from workspace `migrations/`.
  - Compile-time checked SQLx queries backed by `.sqlx/` offline metadata.
  - `health_check()` and `integrity_check()` (`PRAGMA integrity_check`).
- **`open-server` (`open-gw`)**:
  - Clap CLI (`--version`, `--help`, `serve`, `doctor`).
  - Axum HTTP server with `x-request-id` middleware, `TraceLayer`, `/health`, `/ready`, and standardized JSON 404 fallback.
  - Graceful shutdown on `SIGINT` and `SIGTERM`, draining HTTP connections and closing the SQLite pool cleanly.
  - Diagnostic runner (`open-gw doctor`) supporting human-readable and `--json` output.

## Security Defaults Enforced in M1

- `#![forbid(unsafe_code)]` enforced workspace-wide via `[workspace.lints.rust]`.
- Local Mode defaults to `127.0.0.1:8080` and rejects non-loopback bind addresses unless Server Mode is selected explicitly.
- Newly created data directories on Unix are restricted to `0700`.
- Internal database paths, SQL errors, and stack traces are never returned in HTTP `ErrorEnvelope` payloads.
- `open-gw doctor` checks `OPEN_MASTER_KEY` by presence only and never prints secret values.
