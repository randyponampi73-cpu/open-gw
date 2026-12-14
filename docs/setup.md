# Setup & Development Guide

## Prerequisites

- Rust toolchain pinned in [`rust-toolchain.toml`](../rust-toolchain.toml) (`rustc 1.100.0`, `rustfmt`, `clippy`; workspace MSRV `1.94`).
- No external database, Redis, Node.js, or Docker is required. SQLite is bundled via SQLx.
- Verification tools used in CI:
  - `cargo-deny` (`cargo install --locked cargo-deny`)
  - `cargo-audit` (`cargo install --locked cargo-audit`)
  - `sqlx-cli` (`cargo install --locked sqlx-cli --no-default-features --features sqlite`)

## Running `open-gw`

### 1. First-Time Setup (`setup`)

```bash
# Interactive setup (prompts for admin password, min 12 chars — no default password exists)
cargo run --bin open-gw -- setup

# Non-interactive scripted setup (reads password from stdin; never pass secrets as CLI flags)
printf '%s\n' 'my-strong-admin-password' | cargo run --bin open-gw -- setup --password-stdin --username admin
```

`open-gw setup` creates:
- A `0600` master key file (`<data_dir>/master.key`, unless `OPEN_MASTER_KEY` is provided in environment).
- The SQLite database (`WAL`, `foreign_keys = ON`) with all embedded migrations applied.
- The initial administrator account (Argon2id hash), default workspace, default project, encrypted master-key verification canary, and audit log entry.

### 2. Diagnostics (`doctor`)

`open-gw doctor` is **non-mutating** (it inspects SQLite in read-only mode and never creates files or runs migrations):

```bash
cargo run --bin open-gw -- doctor
cargo run --bin open-gw -- doctor --json
```

Checks performed:
1. Configuration parsing and validation.
2. Deployment security posture (flags non-loopback Server Mode without TLS termination).
3. Data directory existence, writability, and owner-only Unix permissions (`0o077`).
4. Read-only SQLite connectivity, applied migration count, `WAL` mode, `foreign_keys = ON`, `PRAGMA integrity_check`, and administrator account presence.
5. TCP bind availability (`AddrInUse` reported as contextual `[WARN]` if `open-gw serve` is already running).
6. Master key presence (`OPEN_MASTER_KEY` env by name only, or `0600` permission check on `master.key`).

### 3. Running the Server (`serve`)

```bash
# Default Local Mode (127.0.0.1:8080, Host/Origin DNS-rebinding guards active)
cargo run --bin open-gw -- serve

# Explicit Server Mode (requires initialized admin account + valid master key)
cargo run --bin open-gw -- serve --mode server --bind 0.0.0.0:8080
```

Press `Ctrl+C` (`SIGINT`) or send `SIGTERM` for graceful shutdown.

### 4. Managing API Keys & Master Key Rotation (`keys`)

```bash
# Create an OPEN API key (`sk-open-<lookup_id>_<secret>`, shown ONCE)
cargo run --bin open-gw -- keys create --project default --name "my-app" --scope gateway:chat

# List API keys (metadata only; never displays secrets or hashes)
cargo run --bin open-gw -- keys list --project default

# Revoke an API key by key ID or lookup ID (prompts unless --yes is passed)
cargo run --bin open-gw -- keys revoke <KEY_ID_OR_LOOKUP_ID> --yes

# Rotate master encryption key and atomically re-encrypt all stored secrets
cargo run --bin open-gw -- keys rotate-master --yes
```

### 5. Inspecting Providers & Models (`providers`, `models`)

```bash
# List built-in providers with official integration & workspace connection status
cargo run --bin open-gw -- providers list

# Test an active provider connection in the default workspace
cargo run --bin open-gw -- providers test <PROVIDER_ID>

# List discovered models and capabilities for the default workspace
cargo run --bin open-gw -- models list
cargo run --bin open-gw -- models list --provider <PROVIDER_ID>
```

> Built-in real provider adapters start as `unverified` / `disabled` until formally verified against official provider documentation. Deterministic mock providers live strictly in `tests/mock-providers` and are never linked into the production `open-gw` binary.

### 6. Gateway Endpoints (`/v1/*`)

All `/v1/*` endpoints require an OPEN API key (`Authorization: Bearer sk-open-...`) and strictly reject dashboard session cookies:

- `GET /v1/models` (scope `models:read`) — lists enabled, available models from connected verified providers in the API key's workspace (plus `open-auto` when at least one model is available).
- `POST /v1/chat/completions` (scope `gateway:chat`) — OpenAI-compatible non-streaming and SSE (`"stream": true`) completions with capability validation, normalized JSON `ErrorEnvelope`, and mid-stream `event: error` termination without `[DONE]`.
- `GET /v1/usage`, `GET /v1/usage/providers`, `GET /v1/usage/models`, `GET /v1/usage/requests` (scope `usage:read`) — project-scoped usage summary, breakdowns, and metadata-only request logs (prompts and response bodies are never logged by default; `UNKNOWN` token counts are returned as `null`, never `0`).

## Configuration

Precedence order (highest wins):
1. CLI flags (`--mode`, `--bind`, `--data-dir`)
2. Environment variables (`OPEN_*`)
3. TOML config file (`--config <PATH>`, or `OPEN_CONFIG`, or OS default `<config_dir>/config.toml`)
4. Safe built-in defaults (`mode = "local"`, `server.bind = "127.0.0.1:8080"`)

### Example `config.toml`

```toml
mode = "local"

[server]
bind = "127.0.0.1:8080"
shutdown_timeout_secs = 15

[storage]
# data_dir = "/var/lib/open"
# database_path = "open.db"
max_connections = 8
busy_timeout_ms = 5000

[security]
# master_key_file = "master.key"
session_ttl_hours = 168
# cookie_secure = true # defaults to false in Local Mode, true in Server Mode
max_body_bytes = 1048576
request_timeout_secs = 30
rate_limit_rpm = 120
allowed_origins = [] # explicit origins only in Server Mode; wildcard '*' is rejected

[logging]
level = "info"    # error | warn | info | debug | trace
format = "pretty" # pretty | json
```

### Environment Variables

| Variable | Description | Default |
| --- | --- | --- |
| `OPEN_CONFIG` | Path to TOML config file | OS config dir (if present) |
| `OPEN_MODE` | `local` or `server` | `local` |
| `OPEN_BIND` | Socket address `HOST:PORT` | `127.0.0.1:8080` |
| `OPEN_SHUTDOWN_TIMEOUT_SECS` | Graceful shutdown timeout (1..=300) | `15` |
| `OPEN_DATA_DIR` | Data directory path | OS standard local data dir |
| `OPEN_DATABASE_PATH` | SQLite file path (absolute or relative to `data_dir`) | `<data_dir>/open.db` |
| `OPEN_DATABASE_MAX_CONNECTIONS` | SQLite pool max connections (1..=64) | `8` |
| `OPEN_DATABASE_BUSY_TIMEOUT_MS` | SQLite busy timeout ms (100..=60000) | `5000` |
| `OPEN_MASTER_KEY` | Active (and optional comma-separated retired) 256-bit master key(s) `<key_id>:<base64>` | unset (uses `master.key` file) |
| `OPEN_MASTER_KEY_FILE` | Path to `0600` master key file | `<data_dir>/master.key` |
| `OPEN_SESSION_TTL_HOURS` | Dashboard session lifetime in hours (1..=720) | `168` |
| `OPEN_COOKIE_SECURE` | Force `Secure` cookie attribute (`true`/`false`) | `false` (local) / `true` (server) |
| `OPEN_MAX_BODY_BYTES` | Max HTTP request body bytes (1024..=16777216) | `1048576` |
| `OPEN_REQUEST_TIMEOUT_SECS` | HTTP request timeout seconds (1..=300) | `30` |
| `OPEN_ALLOWED_ORIGINS` | Comma-separated explicit origins for Server Mode (no `*`) | empty |
| `OPEN_RATE_LIMIT_RPM` | Requests/minute per key or client (1..=100000) | `120` |
| `OPEN_LOG_LEVEL` | `error`, `warn`, `info`, `debug`, `trace` | `info` |
| `OPEN_LOG_FORMAT` | `pretty` or `json` | `pretty` |
| `RUST_LOG` | Optional `tracing_subscriber` filter override | derived from `OPEN_LOG_LEVEL` |

## Verification Commands

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo audit

# SQLx offline query verification requires DATABASE_URL pointing to a migrated SQLite DB:
rm -f /tmp/open-sqlx-check.db
sqlx database create --database-url sqlite:///tmp/open-sqlx-check.db
sqlx migrate run --database-url sqlite:///tmp/open-sqlx-check.db
DATABASE_URL=sqlite:///tmp/open-sqlx-check.db cargo sqlx prepare --check --workspace
rm -f /tmp/open-sqlx-check.db
```
