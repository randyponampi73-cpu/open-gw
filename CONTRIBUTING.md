# Contributing to OPEN (`open-gw`)

Thank you for contributing to OPEN!

## Development Prerequisites

- Rust toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml) (MSRV `1.94`)
- Verification tools: `cargo-deny`, `cargo-audit`, `sqlx-cli` (`--no-default-features --features sqlite`)
- No PostgreSQL, Redis, Node.js, or Docker required.

## Mandatory Pre-PR Checks

Every pull request must pass all checks cleanly:

```bash
cargo fmt --all -- --check
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo audit
```

If you modify SQLx queries or add migrations, regenerate and verify `.sqlx/` offline metadata:

```bash
rm -f /tmp/open-check.db
sqlx database create --database-url sqlite:///tmp/open-check.db
sqlx migrate run --database-url sqlite:///tmp/open-check.db
DATABASE_URL=sqlite:///tmp/open-check.db cargo sqlx prepare --workspace
DATABASE_URL=sqlite:///tmp/open-check.db cargo sqlx prepare --check --workspace
rm -f /tmp/open-check.db
```

## Provider Integration Rules

1. Never use browser cookies, session hijacking, private/undocumented endpoints, or subscription workarounds.
2. Any provider marked `SUPPORTED` must include an official `docs_url`, `verified_at` timestamp, and pass adapter tests against official documentation.
3. Keep `tests/mock-providers` strictly inside `[dev-dependencies]`.
