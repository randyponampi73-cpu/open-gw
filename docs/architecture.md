# Architecture Overview (M2 Identity & Security)

OPEN is built as a modular Rust monolith organized as a Cargo workspace with strict unidirectional crate dependencies and zero cycles.

## Crate Dependency Graph

```text
apps/open-server (binary: open-gw)
  ├── crates/open-auth
  │     ├── crates/open-identity
  │     │     ├── crates/open-storage
  │     │     ├── crates/open-security
  │     │     └── crates/open-core
  │     ├── crates/open-storage
  │     ├── crates/open-security
  │     └── crates/open-core
  ├── crates/open-identity
  ├── crates/open-storage
  │     ├── crates/open-config
  │     │     └── crates/open-core
  │     └── crates/open-core
  ├── crates/open-security
  │     └── crates/open-core
  ├── crates/open-config
  └── crates/open-core
```

Domain crates never depend on `open-server`.

## Crate Responsibilities

- **`open-core`**: Domain IDs (`RequestId`, `WorkspaceId`, `ProjectId`, `UserId`, `SessionId`, `ApiKeyId`, `AuditLogId`), `AppMode`, RBAC roles/permissions (`UserRole`, `WorkspaceRole`, `Permission`), audit enums, 15-category error taxonomy (`ErrorKind`), and sanitized `ErrorEnvelope`.
- **`open-config`**: Layered config loader (defaults → TOML → `OPEN_*` env → CLI overrides) strictly isolated via injected `EnvSource`, `deny_unknown_fields`, loopback enforcement in Local Mode, and `SecurityConfig` validation.
- **`open-security`**: AES-256-GCM AEAD encryption with versioned `KeyRing` and rotation, `0600` master key file permission checks, Argon2id password hashing (min 12 chars), `sk-open-<lookup_id>_<secret>` API key minting + constant-time SHA-256 verification, session/CSRF CSPRNG tokens, zeroized `SecretString`, and redaction utilities.
- **`open-storage`**: Async SQLite pool (`WAL`, `foreign_keys = ON`, `busy_timeout`, bounded pool), embedded SQLx migrations (`0001_init_schema_meta.sql`, `0002_identity_security.sql`), compile-time checked `.sqlx/` queries, non-mutating `inspect_readonly()`, and tenant-scoped repositories for users, sessions, workspaces, workspace members, projects, API keys, encrypted secrets, and audit logs.
- **`open-identity`**: Atomic first-time setup bootstrap (admin + default workspace + default project + encrypted canary), startup canary verification, transactional master-key rotation, and workspace-scoped project management.
- **`open-auth`**: Session login/logout/expiry/revocation, constant-time CSRF verification, API key authentication/revocation, and RBAC + workspace/project authorization (`Authorizer`).
- **`open-server` (`open-gw`)**: Clap CLI (`setup`, `serve`, `doctor`, `keys`), Axum HTTP server with outermost `x-request-id` middleware, sensitive header redaction, `TraceLayer`, Local Mode `Host`/`Origin` DNS-rebinding & CSRF guards, sliding-window rate limiter, body size limit, timeout, baseline security headers, standardized `404`/`405` JSON envelopes, `/admin/api/*` (session + CSRF auth), `/v1/auth/whoami` (API key auth), and graceful shutdown (`SIGINT`/`SIGTERM`).
