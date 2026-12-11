# Rebuild handoff

## Project goal

Build a simple, polished, single-router MikroTik OpenVPN portal with secure owner and client login, user add/list/delete, per-device OpenVPN Connect profiles, and live status. Keep the supplied WinBox-inspired look compact and intuitive. The current deployment keeps its existing public URL; the actual domain belongs in private deployment configuration and must not be baked into this cloneable repository.

The public repository should let another operator clone the same app and configure their own domain, owner identity, router, Redis, and certificates. `OWNER_EMAIL` identifies the deployment owner. `OPENVPN_PUBLIC_HOST` is the public VPN hostname inserted into profiles and must match the RouterOS server certificate identity. The portal website hostname follows the operator's DNS, reverse proxy, and TLS configuration; app URLs remain relative.

## Repository checkpoint

- Canonical source: https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui
- Last verified `main` checkpoint: `aedd44797c77044e9350404d1416bce0cce7d257` (PR #1092).
- Current follow-up branch: `rebuild/issuance-recovery-check-20261211`.
- Issue #1077 tracks the rebuild. Fetch current `main` and inspect the active branch before changing or publishing source.
- The active branch includes tests for reconciliation after a lost certificate-signing response and generic owner/domain configuration. Local formatting, all 69 Rust tests, Clippy with warnings denied, and the release build pass; run GitHub CI on the exact final commit before merge.

## Deployment and safety requirements

- Keep RouterOS as source of truth for VPN users, certificates, server settings, and active sessions. Do not create RouterOS accounts as a shortcut.
- Use persistent SQLite metadata and a private Redis session service. Keep Redis credentials, RouterOS settings, setup tokens, CA roots, TLS keys, and profile-encryption keys out of Git, logs, images, and shared Ruflo memory.
- Preserve the current deployment URL and unrelated DNS, proxy, firewall, and RouterOS settings. Configure each deployment's values privately.
- The complete source tree must be uploaded to the repository; the router downloads the accepted ARM64 image from GHCR. Never deploy a mutable tag or manual file copy.
- Merge only after required checks pass. Deploy an immutable digest to the canary only after checks pass; promote that exact digest after disposable-client acceptance and verified rollback readiness. Read back the running digest and health before reporting success.
- Do not claim production readiness until RouterOS signing/revocation, CRL enforcement, real profile import/connect/revocation, live status, ARM64 image pull, and production health have been verified.

## Current known gaps

- Production device signing and revocation are not wired into the application. RouterOS CSR signing/export request shapes, permissions, CRL distribution/enforcement, and temporary-file cleanup remain target-version acceptance gates.
- The active source checkpoint has no recorded immutable ARM64 publish, router pull/readback, canary acceptance, or real client acceptance.
- Ruflo currently reports `Transport closed` for guidance, memory search, health, routing, and task hooks. Continue safe local work; do not claim Ruflo coordination and do not enable the optional background daemon to work around the outage.

This handoff intentionally excludes deployment hostnames, router addresses, credentials, certificate material, and other private operational evidence.
