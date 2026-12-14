# Architecture Overview (M4 Gateway)

OPEN is built as a modular Rust monolith organized as a Cargo workspace with strict unidirectional crate dependencies and zero cycles.

## Crate Dependency Graph

```text
apps/open-server (binary: open-gw)
  ├── crates/open-api
  │     ├── crates/open-provider
  │     └── crates/open-core
  ├── crates/open-usage
  │     ├── crates/open-provider
  │     ├── crates/open-storage
  │     └── crates/open-core
  ├── crates/open-oauth
  │     ├── crates/open-provider
  │     │     ├── crates/open-security
  │     │     └── crates/open-core
  │     ├── crates/open-storage
  │     ├── crates/open-security
  │     └── crates/open-core
  ├── crates/open-provider
  ├── crates/open-auth
  ├── crates/open-identity
  ├── crates/open-storage
  ├── crates/open-security
  ├── crates/open-config
  └── crates/open-core

[dev-dependencies ONLY — never linked into production open-gw binary]
tests/mock-providers (open-mock-providers)
  ├── crates/open-provider
  ├── crates/open-security
  └── crates/open-core
```

Domain crates never depend on `open-server`, and `open-mock-providers` is strictly restricted to `[dev-dependencies]`.

## Crate Responsibilities

- **`open-core`**: Domain IDs (`RequestId`, `WorkspaceId`, `ProjectId`, `UserId`, `SessionId`, `ApiKeyId`, `AuditLogId`, `ProviderConnectionId`, `ProviderModelId`, `OAuthStateId`, `RequestRecordId`, `RequestAttemptId`, `UsageEventId`), `AppMode`, RBAC roles/permissions, audit enums, 15-category error taxonomy, and sanitized `ErrorEnvelope`.
- **`open-config`**: Layered config loader strictly isolated via injected `EnvSource`, `deny_unknown_fields`, loopback enforcement in Local Mode, and `SecurityConfig` validation.
- **`open-security`**: AES-256-GCM AEAD encryption with versioned `KeyRing` and rotation, `0600` master key file permission enforcement, Argon2id password hashing, `sk-open-<lookup_id>_<secret>` API keys + constant-time SHA-256 verification, session/CSRF CSPRNG tokens, zeroized `SecretString`, and redaction utilities.
- **`open-storage`**: Async SQLite pool (`WAL`, `foreign_keys = ON`, `busy_timeout`), embedded SQLx migrations (`0001`..`0004`), compile-time checked `.sqlx/` queries, non-mutating `inspect_readonly()`, and tenant-scoped repositories (users, sessions, workspaces, projects, API keys, encrypted secrets, audit logs, providers, encrypted provider connections, provider models, atomic single-use `oauth_states`, `requests`, `request_attempts`, and `usage_events`).
- **`open-identity`**: Atomic setup bootstrap, startup canary verification, transactional master-key rotation (covering both `encrypted_secrets` and `provider_connections`), and workspace-scoped project management.
- **`open-auth`**: Session login/logout/expiry/revocation, constant-time CSRF verification, API key authentication/revocation (`models:read`, `gateway:chat`, `usage:read`, `conversations:rw`), and RBAC + workspace/project authorization.
- **`open-provider`**: `ProviderManifest` (enforcing `docs_url` + `verified_at` for `SUPPORTED`), honest built-in catalog (`Unverified`/`Disabled` until verified), isolated object-safe `ProviderAdapter` trait, canonical message schema (`ContentPart`, `UsageStatus`), capability matching (`CapabilitySupport`), normalized fallback eligibility, and outbound SSRF URL validation (`ssrf.rs`).
- **`open-oauth`**: RFC 7636 PKCE (S256), single-use expiring `oauth_states` with encrypted PKCE verifier and atomic replay protection, exact redirect URI validation, token exchange/refresh/revoke, and encrypted BYO API key connection management with model discovery.
- **`open-api`**: OpenAI-compatible gateway DTOs (`ModelsListResponse`, `ChatCompletionRequest`, `ChatCompletionResponse`, `ChatCompletionChunk`), request validation, multimodal canonical conversion, `open-auto` alias support, and honest `UNKNOWN` token handling.
- **`open-usage`**: Transactional recording of gateway requests, provider attempts, and usage events (preserving `UNKNOWN` as SQL `NULL`), plus strictly project-scoped usage summary, provider/model breakdowns, and request logs.
- **`tests/mock-providers`**: Test-only deterministic mock provider covering all 11 PRD Section 16 scenarios (`Success`, `RateLimit`, `QuotaExhausted`, `AuthError`, `Timeout`, `Unavailable`, `InvalidResponse`, `ContextLengthExceeded`, `SafetyRefusal`, `StreamSuccess`, `StreamInterrupted`) plus mock OAuth flows.
- **`open-server` (`open-gw`)**: Clap CLI (`setup`, `serve`, `doctor`, `keys`, `providers`, `models`), Axum HTTP server with security guards, `/admin/api/*`, `/admin/api/providers/*`, `/oauth/{provider_id}/callback`, `/v1/auth/whoami`, `/v1/models`, `/v1/chat/completions` (non-streaming & SSE), `/v1/usage*`, and graceful shutdown.
