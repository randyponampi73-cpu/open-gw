# OPEN (`open-gw`)

**Self-hosted Universal AI Gateway, Multi-Provider Router & Shared Conversation Platform**

> ONE GATEWAY. ONE API KEY. MULTIPLE AUTHORIZED AI PROVIDERS. SHARED CONVERSATION HISTORY. INTELLIGENT ROUTING. SELF-HOSTED CONTROL.

- **Language:** Rust (2024 edition)
- **HTTP / Runtime:** Axum + Tokio + Tower
- **Storage:** SQLite via SQLx (WAL mode, `foreign_keys = ON`, embedded migrations)
- **CLI Binary:** `open-gw` (named `open-gw` to avoid colliding with OS `open` commands)
- **License:** Apache-2.0

## Current Status — Milestone 1 (Foundation)

Milestone 1 establishes the core workspace and runtime foundation:
- Cargo workspace with unidirectional crates: `open-core`, `open-config`, `open-storage`, and `open-server` (`open-gw`).
- Layered configuration (defaults -> TOML -> environment overrides -> CLI flags) with safe local-first defaults (`127.0.0.1:8080`).
- Automatic SQLite initialization, WAL journal mode, `foreign_keys = ON`, embedded SQLx migrations, and compile-time offline query metadata (`.sqlx/`).
- HTTP health & readiness endpoints (`GET /health`, `GET /ready`) with `x-request-id` propagation and standardized error envelopes.
- CLI (`open-gw --version`, `open-gw --help`, `open-gw serve`, `open-gw doctor`) and graceful shutdown on `SIGINT`/`SIGTERM`.

> Note: Real AI provider adapters are intentionally not implemented in M1 (scheduled starting M3 per PRD v2.0).

## Quick Start

```bash
# Run diagnostics (creates data dir & initializes SQLite automatically)
cargo run --bin open-gw -- doctor

# Start OPEN in Local Mode (default bind: 127.0.0.1:8080)
cargo run --bin open-gw -- serve

# Verify health endpoint
curl -s http://127.0.0.1:8080/health | jq .
```

See [docs/setup.md](docs/setup.md) for configuration options, environment variables, and verification commands, and [docs/architecture.md](docs/architecture.md) for crate boundaries.
