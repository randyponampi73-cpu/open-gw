# OPEN (`open-gw`)

**Self-hosted Universal AI Gateway, Multi-Provider Router & Shared Conversation Platform**

> ONE GATEWAY. ONE API KEY. MULTIPLE AUTHORIZED AI PROVIDERS. SHARED CONVERSATION HISTORY. INTELLIGENT ROUTING. SELF-HOSTED CONTROL.

- **Language:** Rust (2024 edition, MSRV 1.94)
- **HTTP / Runtime:** Axum + Tokio + Tower
- **Storage:** SQLite via SQLx (WAL mode, `foreign_keys = ON`, embedded migrations, `.sqlx/` offline cache)
- **Security:** AES-256-GCM AEAD master key encryption + rotation, Argon2id passwords, hashed `HttpOnly` sessions + CSRF, `sk-open-<lookup_id>_<secret>` SHA-256 constant-time API keys, Local Mode `Host`/`Origin` guards, rate limiting, body limits, SSRF URL guard, OAuth 2.0 + PKCE (S256), audit logs
- **CLI Binary:** `open-gw` (named `open-gw` to avoid colliding with OS `open` commands)
- **License:** Apache-2.0

## Current Status — Milestone 4 (Gateway)

Completed milestones:
- **M1 — Foundation:** Cargo workspace, layered config, SQLite WAL + embedded migrations, `/health`, `/ready`, `open-gw doctor`, graceful shutdown.
- **M2 — Identity & Security:** `open-security`, `open-identity`, `open-auth`, `open-gw setup`, Argon2id admin, `HttpOnly` sessions + CSRF, `sk-open-...` API keys, RBAC & tenant isolation, AES-256-GCM master key encryption + rotation, Local Mode Host/Origin guards, rate/body/timeout limits, `audit_logs`.
- **M3 — Provider Engine:** `open-provider` (`ProviderManifest`, honest built-in catalog, `ProviderAdapter`, canonical message schema, capability matching, SSRF guard), `open-oauth` (PKCE S256 + atomic single-use `oauth_states` + encrypted BYO keys), test-only `tests/mock-providers`, `/admin/api/providers/*`, `/oauth/{provider_id}/callback`, `open-gw providers|models`.
- **M4 — Gateway:**
  - `open-api`: OpenAI-compatible DTOs, validation, multimodal canonical mapping, `open-auto` alias, and SSE chunk conversion (`UNKNOWN` token counts never reported as `0`).
  - `open-usage`: Atomic request logging (`requests`), provider attempt tracking (`request_attempts`), and project-scoped usage aggregation (`usage_events`) without logging prompts/responses.
  - Gateway endpoints (strictly OPEN API key authenticated, never session cookies): `GET /v1/models`, `POST /v1/chat/completions` (non-streaming & SSE streaming with pre-first-byte error mapping and mid-stream `event: error` without `[DONE]`), `GET /v1/usage`, `GET /v1/usage/providers`, `GET /v1/usage/models`, `GET /v1/usage/requests`.

> Note: Conversation Engine (M5), Routing Policies & Fallback/Cooldown/Idempotency (M6), and Leptos Dashboard (M7) are scheduled next per PRD v2.0.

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
