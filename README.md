# OPEN (`open-gw`)

**Self-hosted AI gateway:** one OpenAI-compatible API key in front of multiple authorized AI providers, with shared conversation history, priority routing with fallback, and a built-in dashboard. Single Rust binary, SQLite, Apache-2.0.

![OPEN dashboard](docs/assets/dashboard.png)

## Quick start (one click)

```bash
curl -fsSL https://raw.githubusercontent.com/randyponampi73-cpu/open-gw/main/scripts/install.sh | bash
open-gw serve
```

Then open **http://127.0.0.1:8080/setup** and click **Initialize OPEN Gateway**. OPEN creates the master key, the admin account and a starter API key (shown once). No config files needed.

From source: `cargo install --path apps/open-server --locked` (Rust ≥ 1.94).

## Use it

```bash
curl http://127.0.0.1:8080/v1/chat/completions \
  -H "Authorization: Bearer sk-open-..." -H "Content-Type: application/json" \
  -d '{"model":"open-auto","messages":[{"role":"user","content":"Hello"}]}'
```

## Features

- **OpenAI-compatible API:** `/v1/chat/completions` (JSON + SSE), `/v1/models`, `/v1/usage*`
- **Conversations:** stateless by default; stateful with `open.conversation_id`, portable across providers, context-window trimming
- **Routing:** manual or priority policy per project, fallback only for safe errors, cooldowns, backoff, `Idempotency-Key`
- **Dashboard:** setup wizard, providers, API keys, conversations, usage, audit log, backup
- **Security:** AES-256-GCM encrypted credentials, Argon2id, HttpOnly sessions + CSRF, hashed API keys, project isolation, rate limits, SSRF guard, audit log; prompts and responses are not logged

## CLI

| Command | Purpose |
|---|---|
| `open-gw serve` | start the gateway and dashboard |
| `open-gw setup` / `doctor` / `status` | CLI setup, diagnostics, status |
| `open-gw providers` / `models` | provider catalog and models |
| `open-gw keys ...` | manage API keys |
| `open-gw backup create\|restore` | consistent SQLite backup and restore |
| `open-gw config show` | effective config (secrets redacted) |

## Status and limitations

Version 0.1.0, **not production-ready**.

- No real provider adapter is verified yet; adapters are listed as unverified/disabled. Only test-only mock providers have been exercised.
- The dashboard is embedded vanilla HTML/JS (not Leptos) to keep a single binary with no Node/wasm toolchain.
- Install script and release workflow are untested against a real GitHub release.
- No load test or external security review yet.

## Docs

[Setup](docs/setup.md) · [Architecture](docs/architecture.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

License: Apache-2.0
