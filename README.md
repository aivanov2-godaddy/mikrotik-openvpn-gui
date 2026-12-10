# MikroTik OpenVPN Portal

A simple, single-router OpenVPN portal for one MikroTik RB5009. The Rust service will provide owner and client sign-in, straightforward VPN user management, and ready-to-import OpenVPN profiles for Windows, macOS, Android, and iPhone/iPad.

The production web address remains `https://vpn.wanted.sx`.

## Rebuild status

The repository history was reset on 2026-12-10. This is a new implementation, not a working release. The last recorded RouterOS inspection found no containers; the last public checks returned Cloudflare 525 for production and 502 for development. These are historical observations, not current health checks. Do not treat this README, issue #1077, or a successful local test as deployment evidence.

The project goal and work breakdown are in [`docs/rebuild/00-product-plan.md`](docs/rebuild/00-product-plan.md). The ready-to-paste context for another chat is in [`docs/rebuild/10-handoff.md`](docs/rebuild/10-handoff.md).

## Core rules

- RouterOS is authoritative for the OpenVPN listener, VPN users, certificates, and active sessions.
- The portal is single-router and excludes multi-tenancy.
- Do not create RouterOS accounts or rotate the existing Redis password.
- Keep Redis private; keep durable account metadata in persistent storage.
- Add/delete must verify RouterOS state before reporting success.
- Publish and canary-test immutable ARM64 images before production promotion.
