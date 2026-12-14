# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **OPEN (`open-gw`)**, please report it responsibly via GitHub Security Advisories rather than opening a public issue.

## Security Architecture Highlights

- **Secrets at rest:** All provider API keys and OAuth tokens are encrypted with AES-256-GCM (AEAD with tenant/provider AAD binding) using a versioned master key stored outside SQLite (`OPEN_MASTER_KEY` env or `0600` key file). Supports atomic key rotation (`open-gw keys rotate-master`).
- **Passwords & Sessions:** Argon2id password hashing (minimum 12 characters, zero default passwords). Dashboard sessions use CSPRNG tokens stored hashed, `HttpOnly`, `SameSite=Strict` cookies, and constant-time CSRF verification.
- **OPEN API Keys:** `sk-open-<lookup_id>_<secret>` format with 32-byte CSPRNG secret, SHA-256 constant-time verification, project/workspace scoping, and one-time reveal.
- **Local Mode Hardening:** Loopback-only bind (`127.0.0.1`), strict `Host` header allowlist (blocks DNS rebinding), `Origin` validation on state-changing requests, no CORS wildcards, and strict CSP on the embedded dashboard.
- **Server Mode Enforcement:** Requires explicit `--mode server`, initialized admin account, valid master key, rate limiting, request body limits, timeouts, and security audit logs.
- **Provider Policy & SSRF:** Built-in catalog only; unverified providers are disabled by default; outbound URLs block private/link-local/metadata IP ranges.
- **Privacy:** Prompts and model responses are not written to request logs by default.
