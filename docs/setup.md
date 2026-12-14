# Setup & Development Guide

## Prerequisites

- Rust toolchain pinned in [`rust-toolchain.toml`](../rust-toolchain.toml) (`rustc 1.100.0`, `rustfmt`, `clippy`; workspace MSRV `1.94`).
- No external database, Redis, Node.js, or Docker is required. SQLite is bundled via SQLx.
- Verification tools used in CI:
  - `cargo-deny` (`cargo install --locked cargo-deny`)
  - `cargo-audit` (`cargo install --locked cargo-audit`)
  - `sqlx-cli` (`cargo install --locked sqlx-cli --no-default-features --features sqlite`)

## Running `open-gw`

### 1. One-Click Browser Setup (Fastest — Local Mode)

```bash
# Start OPEN in Local Mode (default bind: 127.0.0.1:8080)
open-gw serve

# Open http://127.0.0.1:8080/setup in your browser:
# - Choose or generate a strong admin password (min 12 chars)
# - Click "Initialize OPEN Gateway"
# - Copy your starter `sk-open-...` API key and start chatting immediately
```

### 1b. CLI First-Time Setup (`setup` — Scriptable / Server Mode)

```bash
# Interactive setup (prompts for admin password, min 12 chars — no default password exists)
open-gw setup

# Non-interactive scripted setup (reads password from stdin; never pass secrets as CLI flags)
printf '%s\n' 'my-strong-admin-password' | open-gw setup --password-stdin --username admin
```

`open-gw setup` creates:
- A `0600` master key file (`<data_dir>/master.key`, unless `OPEN_MASTER_KEY` is provided in environment).
- The SQLite database (`WAL`, `foreign_keys = ON`) with all embedded migrations (`0001`–`0006`) applied.
- The initial administrator account (Argon2id hash), default workspace, default project, encrypted master-key verification canary, and audit log entry.

### 2. Diagnostics, Status & Config (`doctor`, `status`, `config show`)

`open-gw doctor` and `open-gw status` are **non-mutating** (they inspect SQLite in read-only mode and never create files or run migrations):

```bash
open-gw doctor
open-gw doctor --json
open-gw status
open-gw config show
```

### 3. Running the Server (`serve`)

```bash
# Default Local Mode (127.0.0.1:8080, Host/Origin DNS-rebinding guards active, embedded Dashboard on /)
open-gw serve

# Explicit Server Mode (requires initialized admin account + valid master key)
open-gw serve --mode server --bind 0.0.0.0:8080
```

Press `Ctrl+C` (`SIGINT`) or send `SIGTERM` for graceful shutdown.

### 4. Managing API Keys & Master Key Rotation (`keys`)

```bash
open-gw keys create --project default --name "my-app" --scope gateway:chat
open-gw keys list --project default
open-gw keys revoke <KEY_ID_OR_LOOKUP_ID> --yes
open-gw keys rotate-master --yes
```

### 5. Safe SQLite Backups & Restore (`backup`)

OPEN uses SQLite `VACUUM INTO` (safe while WAL is active) and verifies `PRAGMA integrity_check` before completing:

```bash
open-gw backup create --output /path/to/open-backup.db
open-gw backup restore /path/to/open-backup.db --yes
```

### 6. Inspecting Providers & Models (`providers`, `models`)

```bash
open-gw providers list
open-gw providers test <PROVIDER_ID>
open-gw models list
```

> Built-in real provider adapters start as `unverified` / `disabled` until formally verified against official provider documentation. Deterministic mock providers live strictly in `tests/mock-providers` and are never linked into the production `open-gw` binary.

### 7. Gateway Endpoints (`/v1/*`)

All `/v1/*` endpoints require an OPEN API key (`Authorization: Bearer sk-open-...`) and strictly reject dashboard session cookies:

- `GET /v1/models` (scope `models:read`) — enabled, available models from connected verified providers plus `open-auto`.
- `POST /v1/chat/completions` (scope `gateway:chat`) — OpenAI-compatible non-streaming & SSE streaming, Manual/Priority routing with safe fallback & cooldown, optional `Idempotency-Key`, and stateless or stateful (`open.conversation_id` / `open.create_conversation`) execution.
- `GET/POST /v1/conversations`, `GET/DELETE /v1/conversations/{id}`, `GET /v1/conversations/{id}/messages` (scope `conversations:rw`) — project-isolated canonical conversation history resumable across providers.
- `GET /v1/usage`, `/v1/usage/providers`, `/v1/usage/models`, `/v1/usage/requests` (scope `usage:read`) — project-scoped usage and metadata-only logs (`UNKNOWN` is returned as `null`, never `0`).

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
