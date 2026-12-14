# Architecture Overview (v0.1.0 — Complete MVP)

OPEN (`open-gw`) is a self-hosted modular Rust monolith organized as a Cargo workspace with strict unidirectional crate dependencies and zero cycles.

## Crate Dependency Graph

```text
apps/open-server (binary: open-gw — embeds dashboard/assets/* via include_str!)
  ├── crates/open-api            (OpenAI-compatible DTOs, validation, SSE chunks)
  │     ├── crates/open-provider
  │     └── crates/open-core
  ├── crates/open-conversation   (Canonical shared history & deterministic context builder)
  │     ├── crates/open-provider
  │     ├── crates/open-storage
  │     └── crates/open-core
  ├── crates/open-router         (Manual/Priority routing, cooldowns, backoff+jitter, idempotency)
  │     ├── crates/open-provider
  │     ├── crates/open-security
  │     ├── crates/open-storage
  │     └── crates/open-core
  ├── crates/open-usage          (Transactional request/attempt/usage logging & aggregation)
  │     ├── crates/open-provider
  │     ├── crates/open-storage
  │     └── crates/open-core
  ├── crates/open-oauth          (RFC 7636 PKCE S256, single-use oauth_states, encrypted BYO keys)
  │     ├── crates/open-provider
  │     ├── crates/open-storage
  │     ├── crates/open-security
  │     └── crates/open-core
  ├── crates/open-provider       (Manifest, catalog, ProviderAdapter trait, capabilities, SSRF guard)
  ├── crates/open-auth           (Sessions, CSRF, sk-open-... API keys, RBAC & tenant isolation)
  ├── crates/open-identity       (Atomic setup bootstrap, canary check, master key rotation)
  ├── crates/open-storage        (SQLite WAL, migrations 0001..0006, .sqlx/, VACUUM INTO backup/restore)
  ├── crates/open-security       (AES-256-GCM AEAD + KeyRing, Argon2id, SHA-256 constant-time, redaction)
  ├── crates/open-config         (Layered TOML/env/CLI config with strict validation)
  └── crates/open-core           (Prefixed IDs, AppMode, RBAC types, 15-category error taxonomy)

[dev-dependencies ONLY — never linked into the production open-gw binary]
tests/mock-providers (open-mock-providers)
```

Domain crates never depend on `open-server`, and `open-mock-providers` is strictly restricted to `[dev-dependencies]`.

## Database Schema (Migrations `0001`–`0006`)

1. `0001_init_schema_meta.sql` — `schema_meta`
2. `0002_identity_security.sql` — `users`, `sessions`, `workspaces`, `workspace_members`, `projects`, `api_keys`, `encrypted_secrets`, `audit_logs`
3. `0003_provider_engine.sql` — `providers`, `provider_connections`, `provider_models`, `oauth_states`
4. `0004_gateway_usage.sql` — `requests`, `request_attempts`, `usage_events`
5. `0005_conversations.sql` — `conversations`, `messages`
6. `0006_routing_reliability.sql` — `routing_policies`, `provider_cooldowns`, `idempotency_keys`

All runtime queries enforce `workspace_id` and `project_id` boundaries, use `foreign_keys = ON` + `WAL` mode, and are verified offline via `.sqlx/` metadata.
