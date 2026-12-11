# Rebuild handoff

## Project goal

Build a simple, polished, single-router MikroTik OpenVPN portal with secure owner and client login, user add/list/delete, password-authenticated OpenVPN Connect profiles, and live status. Keep the supplied WinBox-inspired look compact and intuitive. The current deployment keeps its existing public URL; the actual domain belongs in private deployment configuration and must not be baked into this cloneable repository.

The public repository should let another operator clone the same app and configure their own domain, owner identity, router, Redis, and certificates. `OWNER_EMAIL` identifies the deployment owner. `OPENVPN_PUBLIC_HOST` is the public VPN hostname inserted into profiles and must match the RouterOS server certificate identity. The portal website hostname follows the operator's DNS, reverse proxy, and TLS configuration; app URLs remain relative.

## Repository checkpoint

- Canonical source: https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui
- Current `main` checkpoint: `24489565591273f3c319031d8d9cf9707e475575` (PR #1096; private RouterOS connect-address support).
- Issue #1077 tracks the rebuild. Fetch current `main` and inspect the active branch before changing or publishing source.
- PRs #1094 and #1096 passed the ARM64 build, Rust checks, and CodeQL checks before merge. The app catalog exposes optional RouterOS access and mounted-secret settings, and the portal can pin HTTPS connections to a private router address while validating the configured hostname.

## Deployment and safety requirements

- Keep RouterOS as source of truth for VPN users, certificates, server settings, and active sessions. Do not create RouterOS accounts as a shortcut.
- Use persistent SQLite metadata and a private Redis session service. Keep Redis credentials, RouterOS settings, setup tokens, CA roots, TLS keys, and profile-encryption keys out of Git, logs, images, and shared Ruflo memory.
- Preserve the current deployment URL and unrelated DNS, proxy, firewall, and RouterOS settings. Configure each deployment's values privately.
- The complete source tree must be uploaded to the repository; the router downloads the accepted ARM64 image from GHCR. Never deploy a mutable tag or manual file copy.
- Merge only after required checks pass. Deploy an immutable digest to the canary only after checks pass; promote that exact digest after disposable-client acceptance and verified rollback readiness. Read back the running digest and health before reporting success.
- Do not claim production readiness until RouterOS server/pool/profile setup, real password-profile import/connect and account revocation, live status, ARM64 image pull, and production health have been verified. Optional certificate-per-device issuance/revocation is a separate capability and requires its own RouterOS/CRL acceptance.

## Current known gaps

- RouterOS server/pool/profile configuration has not yet been applied or verified for the live deployment. Optional certificate-per-device signing and revocation still require validation of RouterOS CSR signing/export requests, permissions, CRL distribution/enforcement, and temporary-file cleanup.
- No immutable release promotion, canary acceptance, or real client acceptance is recorded for this checkpoint.
- Ruflo currently reports `Transport closed` for guidance, memory search, health, routing, and task hooks. Continue safe local work; do not claim Ruflo coordination and do not enable the optional background daemon to work around the outage.

This handoff intentionally excludes deployment hostnames, router addresses, credentials, certificate material, and other private operational evidence.
