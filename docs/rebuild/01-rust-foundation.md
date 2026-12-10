# Task 01 — Rust foundation

## Scope

Create a small Rust workspace with a production Axum service, static frontend, config validation, tracing that redacts secrets, health/readiness endpoints, migrations, and repeatable local/CI builds.

## Initial crate research

Cargo registry lookup on 2026-12-10 found: axum 0.8.9, sqlx 0.9.1, argon2 0.6.0, tower-sessions 0.15.0, tower-sessions-redis-store 0.17.0, reqwest 0.13.5, tower-http 0.7.1. Pin resolved versions with Cargo.lock; do not adopt Redis 2.0 prerelease for the existing service.

## Checks

- `cargo fmt --check`
- `cargo clippy --all-targets --all-features -- -D warnings`
- `cargo test --all-targets`
- `cargo audit` or the repository's pinned dependency audit
- Container build for linux/arm64
