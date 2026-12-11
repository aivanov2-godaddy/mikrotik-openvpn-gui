# Task 09 — Acceptance and blockers

## Acceptance checklist

- [x] Rust tests, formatting, and lint passed on the last verified source checkpoint.
- [ ] Browser and mobile UI checks pass.
- [ ] Owner setup/login/logout and client username/email login pass.
- [ ] Duplicate add is rejected before RouterOS mutation.
- [ ] Add succeeds only after exact RouterOS readback and profile validation.
- [ ] Delete confirms target, revokes access, verifies absence, and preserves unrelated accounts.
- [ ] OpenVPN Connect import/connect works on supported desktop and mobile clients.
- [ ] Live status updates work without refresh and remain isolated to the signed-in client.
- [ ] Tested immutable ARM64 digest passes canary acceptance.
- [ ] The complete reviewed source tree is pushed to the canonical GitHub repository; project commits and PRs are authored only by the repository owner.
- [ ] RouterOS pulls the same accepted ARM64 digest from GHCR; deployment does not use a floating tag or manual file copy.
- [ ] Production runs the accepted digest and reports healthy.

## Generic clone configuration

- Each operator sets `OWNER_EMAIL` and `OPENVPN_PUBLIC_HOST` in deployment configuration. Portal DNS, reverse proxy, and TLS follow the hostname the operator controls; the application uses relative URLs and has no fixed portal domain.
- `OPENVPN_PUBLIC_HOST` is used in downloaded profiles and must match the RouterOS server-certificate identity. Profile issuance fails closed if the certificate-reported hostname differs.
- Redis, RouterOS API credentials, CA roots, profile-encryption keys, setup tokens, and TLS keys belong in the operator's secret/configuration store. They must not be committed or embedded in the image.
- The repository is a single-router application. It contains no production hostname, owner email, router address, certificate, or private deployment evidence.

## Current source state

The current `main` checkpoint is `24489565591273f3c319031d8d9cf9707e475575` (PR #1096), following PR #1094. PR #1096 adds an optional private RouterOS connect address while keeping the HTTPS hostname and certificate validation intact. Both changes passed their ARM64, Rust, and CodeQL checks before merge. The repository remains generic: owner identity, RouterOS access, public VPN hostname, and secret file paths are deployment configuration.

The application has owner/client authentication, Redis-backed sessions, persistent SQLite metadata, owner-only RouterOS inventory, managed OVPN user add/delete readback, client-scoped status and device lists, encrypted profile storage, and profile validation. Production still has no RouterOS device-issuance/revocation backend configured, so new client certificates and downloadable profiles are not production-ready.

## Live acceptance blockers

- The portal origin, Redis session service, RouterOS REST connection, and mounted secrets must be configured and verified for each operator's deployment. The standard runtime requires only the portal and private Redis containers; SQLite uses the portal's persistent data mount.
- RouterOS signing/export request shapes, least-privilege permissions, CRL distribution/enforcement, and temporary-file cleanup remain unverified on the target RouterOS release.
- No immutable release digest has been correlated with an accepted RouterOS pull and canary; real client import/connect/revocation acceptance and production health checks also remain outstanding.
- Ruflo currently returns `Transport closed` for guidance, memory search, health, routing, and task hooks. No Ruflo coordination result or background worker is claimed; continue local work without enabling the optional daemon.
