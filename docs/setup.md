# Setup & Development Guide

## Prerequisites

- Rust toolchain pinned in [`rust-toolchain.toml`](../rust-toolchain.toml) (`rustc 1.100.0`, `rustfmt`, `clippy`).
- No external database, Redis, Node.js, or Docker is required. SQLite is bundled via SQLx.
- Optional verification tools used in CI:
  - `cargo-deny` (`cargo install --locked cargo-deny`)
  - `cargo-audit` (`cargo install --locked cargo-audit`)
  - `sqlx-cli` (`cargo install --locked sqlx-cli --no-default-features --features sqlite`)

## Running `open-gw`

### Diagnostics (`doctor`)

```bash
cargo run --bin open-gw -- doctor
cargo run --bin open-gw -- doctor --json
```

`open-gw doctor` checks:
1. Configuration parsing and validation.
2. Deployment security posture (flags non-loopback Server Mode without TLS termination).
3. Data directory existence, writability, and Unix permissions.
4. SQLite connectivity, migrations, `WAL` mode, `foreign_keys = ON`, and `PRAGMA integrity_check`.
5. TCP bind availability.
6. Presence of `OPEN_MASTER_KEY` by name only (values are never printed).

### Running the Server (`serve`)

```bash
# Default Local Mode (127.0.0.1:8080)
cargo run --bin open-gw -- serve

# Custom port and isolated data directory
cargo run --bin open-gw -- serve --bind 127.0.0.1:8081 --data-dir ./tmp-data

# Explicit Server Mode (required for non-loopback bind addresses)
cargo run --bin open-gw -- serve --mode server --bind 0.0.0.0:8080
```

Press `Ctrl+C` (`SIGINT`) or send `SIGTERM` for graceful shutdown.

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
# Optional; defaults to the OS-standard local data directory for OPEN.
# data_dir = "/var/lib/open"
# database_path = "open.db"
max_connections = 8
busy_timeout_ms = 5000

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
| `OPEN_LOG_LEVEL` | `error`, `warn`, `info`, `debug`, `trace` | `info` |
| `OPEN_LOG_FORMAT` | `pretty` or `json` | `pretty` |

## Verification Commands

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo audit
cargo sqlx prepare --check --workspace
```
