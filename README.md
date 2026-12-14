# OPEN (`open-gw`)

**Self-hosted Universal AI Gateway, Multi-Provider Router & Shared Conversation Platform**

> ONE GATEWAY. ONE API KEY. MULTIPLE AUTHORIZED AI PROVIDERS. SHARED CONVERSATION HISTORY. INTELLIGENT ROUTING. SELF-HOSTED CONTROL.

- **Language:** Rust (2024 edition, MSRV 1.94)
- **HTTP / Runtime:** Axum + Tokio + Tower
- **Storage:** SQLite via SQLx (WAL mode, `foreign_keys = ON`, embedded migrations, `.sqlx/` offline cache)
- **Security:** AES-256-GCM AEAD master key encryption + rotation, Argon2id passwords, hashed `HttpOnly` sessions + CSRF, `sk-open-<lookup_id>_<secret>` SHA-256 constant-time API keys, Local Mode `Host`/`Origin` guards, rate limiting, body limits, audit logs
- **CLI Binary:** `open-gw` (named `open-gw` to avoid colliding with OS `open` commands)
- **License:** Apache-2.0

## Current Status — Milestone 2 (Identity & Security)

Completed milestones:
- **M1 — Foundation:** Cargo workspace, layered config, SQLite WAL + embedded migrations, `/health`, `/ready`, `open-gw doctor`, graceful shutdown.
- **M2 — Identity & Security:**
  - Crates: `open-security`, `open-identity`, `open-auth` (strictly unidirectional dependencies).
  - `open-gw setup`: generates `0600` master key file (outside SQLite), initializes SQLite, creates admin account (Argon2id, no default password), default workspace, default project, and encrypted canary.
  - Session cookies (`HttpOnly`, `SameSite=Strict`, `Secure` in Server Mode) + per-session `X-CSRF-Token`.
  - OPEN API keys (`sk-open-<lookup_id>_<secret>`, 32-byte CSPRNG secret, indexed `lookup_id` + constant-time `SHA-256` verification, shown once).
  - Workspace & project RBAC authorization layer, `audit_logs`, Local Mode `Host`/`Origin` DNS-rebinding & CSRF guards, rate limiter, body size limit, request timeout, and sensitive header redaction.
  - CLI commands: `open-gw setup`, `open-gw serve`, `open-gw doctor`, `open-gw keys create|list|revoke|rotate-master`.

> Note: AI provider adapters, `/v1/models`, `/v1/chat/completions`, conversation engine, routing, and Leptos dashboard are scheduled for M3–M7 per PRD v2.0.

## Quick Start

```bash
# 1. Run initial setup (creates 0600 master key, SQLite DB, admin user, default workspace & project)
cargo run --bin open-gw -- setup

# 2. Run non-mutating diagnostics
cargo run --bin open-gw -- doctor

# 3. Start OPEN in Local Mode (default bind: 127.0.0.1:8080)
cargo run --bin open-gw -- serve

# 4. Create an OPEN API key (secret shown once)
cargo run --bin open-gw -- keys create --name "my-local-app"
```

See [docs/setup.md](docs/setup.md) for full configuration, environment variables, and verification commands, and [docs/architecture.md](docs/architecture.md) for crate boundaries and security architecture.
