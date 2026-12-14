# Changelog

All notable changes to **OPEN (`open-gw`)** are documented here.

## [0.1.0] — 2026-12-14

Complete MVP release covering Milestones M1–M8:

- **M1 — Foundation:** Cargo workspace (`open-core`, `open-config`, `open-storage`, `open-server`), layered TOML/env/CLI configuration, SQLite WAL + `foreign_keys = ON` + embedded migrations, `/health`, `/ready`, non-mutating `open-gw doctor`, graceful shutdown.
- **M2 — Identity & Security:** AES-256-GCM AEAD encryption + versioned `KeyRing` rotation, Argon2id admin accounts, `HttpOnly` sessions + CSRF, `sk-open-<lookup_id>_<secret>` API keys, RBAC & workspace/project isolation, Local Mode Host/Origin DNS-rebinding guards, sliding-window rate limiter, `audit_logs`.
- **M3 — Provider Engine:** `ProviderManifest` with `docs_url` + `verified_at` enforcement, honest built-in catalog, isolated `ProviderAdapter` trait, canonical message schema, Model & Capability Registry, SSRF URL guard, RFC 7636 OAuth 2.0 + PKCE (`S256`) with atomic single-use `oauth_states`, encrypted BYO API keys, and test-only `open-mock-providers`.
- **M4 — Gateway:** OpenAI-compatible `GET /v1/models` and `POST /v1/chat/completions` (non-streaming & SSE with pre-first-byte error mapping and mid-stream `event: error` without `[DONE]`), error normalization, metadata-only request logs, and project-scoped `/v1/usage*` (never fabricating `UNKNOWN` as `0`).
- **M5 — Conversation Engine:** Shared canonical conversations (`conversations`, `messages`), `/v1/conversations*` CRUD, stateless vs stateful completion modes, deterministic context window builder (pinned system prompt + oldest-first trimming), and seamless cross-provider continuation.
- **M6 — Routing & Reliability:** Manual & Priority routing policies, capability filtering, automatic fallback for eligible transient errors only (never on safety refusals or auth errors), bounded exponential backoff with jitter, auto-expiring provider/model cooldowns, explainable routing decisions, and `Idempotency-Key` replay/conflict protection.
- **M7 — Dashboard MVP & One-Click Setup:** Single-binary embedded responsive dark/light dashboard (`/`) with Local Mode One-Click Setup Wizard (`/setup`), Overview, Providers wizard, API Keys, Conversations viewer, Routing & Settings.
- **M8 — Production Readiness:** Live-safe SQLite `VACUUM INTO` backup & verified restore (`open-gw backup create|restore`, `POST /admin/api/backups`), `open-gw status`, `open-gw config show`, one-command installer (`scripts/install.sh`), and cross-platform GitHub Actions CI/Release pipelines.
