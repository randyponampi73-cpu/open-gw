# OPEN (`open-gw`)

**Self-hosted Universal AI Gateway, Multi-Provider Router & Shared Conversation Platform**

> ONE GATEWAY. ONE API KEY. MULTIPLE AUTHORIZED AI PROVIDERS. SHARED CONVERSATION HISTORY. INTELLIGENT ROUTING. SELF-HOSTED CONTROL.

- **Language:** Rust (2024 edition, MSRV 1.94)
- **HTTP / Runtime:** Axum + Tokio + Tower
- **Storage:** SQLite via SQLx (WAL mode, `foreign_keys = ON`, embedded migrations, `.sqlx/` offline cache)
- **Security:** AES-256-GCM AEAD master key encryption + rotation, Argon2id passwords, hashed `HttpOnly` sessions + CSRF, `sk-open-<lookup_id>_<secret>` SHA-256 constant-time API keys, Local Mode `Host`/`Origin` guards, rate limiting, body limits, SSRF URL guard, OAuth 2.0 + PKCE (S256), audit logs
- **CLI Binary:** `open-gw` (named `open-gw` to avoid colliding with OS `open` commands)
- **License:** Apache-2.0

## Current Status — Milestone 3 (Provider Engine)

Completed milestones:
- **M1 — Foundation:** Cargo workspace, layered config, SQLite WAL + embedded migrations, `/health`, `/ready`, `open-gw doctor`, graceful shutdown.
- **M2 — Identity & Security:** `open-security`, `open-identity`, `open-auth`, `open-gw setup`, Argon2id admin, `HttpOnly` sessions + CSRF, `sk-open-...` API keys, RBAC & tenant isolation, AES-256-GCM master key encryption + rotation, Local Mode Host/Origin guards, rate/body/timeout limits, `audit_logs`.
- **M3 — Provider Engine:**
  - `open-provider`: `ProviderManifest` (enforcing `docs_url` + `verified_at` for `SUPPORTED`), built-in provider catalog (real adapters honestly disabled as `UNVERIFIED` until verified against official docs), isolated `ProviderAdapter` trait, canonical message schema, Model & Capability Registry (`SUPPORTED`/`UNSUPPORTED`/`UNKNOWN`), and outbound SSRF protection.
  - `open-oauth`: Encrypted BYO API key connections, OAuth 2.0 + PKCE (S256) framework with atomic single-use `oauth_states` replay protection, exact redirect URI enforcement, token refresh, and revoke/disconnect.
  - `tests/mock-providers`: Test-only deterministic mock provider covering all 11 PRD Section 16 scenarios (never linked into the production `open-gw` binary).
  - Admin Provider APIs (`/admin/api/providers/*`, `/oauth/{provider_id}/callback`) and CLI commands (`open-gw providers list|test`, `open-gw models list`).

> Note: Gateway inference endpoints (`/v1/models`, `/v1/chat/completions`, SSE), Conversation Engine, Routing & Fallback, and Leptos Dashboard are scheduled for M4–M7 per PRD v2.0.

## Quick Start

```bash
# 1. Run initial setup
cargo run --bin open-gw -- setup

# 2. Run non-mutating diagnostics
cargo run --bin open-gw -- doctor

# 3. Inspect built-in provider catalog & discovered models
cargo run --bin open-gw -- providers list
cargo run --bin open-gw -- models list

# 4. Start OPEN in Local Mode (default bind: 127.0.0.1:8080)
cargo run --bin open-gw -- serve
```

See [docs/setup.md](docs/setup.md) and [docs/architecture.md](docs/architecture.md) for full details.
