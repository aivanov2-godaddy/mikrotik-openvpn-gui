# Task 09 — Acceptance and current state

## Release checkpoint

- Current repository checkpoint: commit `e5fd035a98739e609d58d52a7a3598badfaf9ee0` on `main` (PR #1114), based on application commit `7e5e61fc16742f525ccf46c52e45c8e6556f5f64` (PR #1113). The workspace label contains the OpenVPN logo; the Ocean Haze background remains enabled.
- GHCR image tag `v2.9.8` resolves to the Linux ARM64 manifest digest `sha256:fa43d337c056e8a0cf47fe976e4cae499816f3197ba92966cefe78ff513a4b62`.
- GitHub Actions run 48912658105 published the image from the tagged `main` commit successfully.
- Both deployment definitions pin the portal to that immutable digest. The RouterOS App definition maps host port `2053` to container port `8443`, keeps Redis private, persists `/data`, and uses `unless-stopped` restart policy. SQLite is embedded in the portal, so no SQL container is required.
- Runtime domains, owner details, RouterOS access, Redis credentials, and TLS material belong to the operator's deployment environment and must not be committed here.

## Visual invariant

- Keep the user-provided sign-in card unchanged. Header/logo work belongs in the top bar and Workspace control; do not alter the sign-in card markup or its `.login-card`, `.signin-form`, and field styling without a new user direction.

## Release acceptance observation (2026-12-12)

- v2.9.8 was verified running as Linux/ARM64 on the target router with its published immutable image identity. Public and direct-origin readiness checks passed with TLS certificate verification enabled. Both portal and private Redis have start-on-boot enabled.
- Owner login, disposable client creation/login, authorization isolation, and password-only profile download passed. OpenVPN Community 2.7.10 established a real TAP tunnel, received an address, and exchanged packets with the tunnel peer; RouterOS and the portal both reported the active session.
- Active-client deletion exposed a timing defect: RouterOS acknowledged disconnect before the session disappeared, so the portal's immediate readback returned `vpn_user_disconnect_unverified`. Credentials were disabled, reconnect returned `AUTH_FAILED`, and a later delete retry completed cleanup. v2.9.8 therefore has not passed the complete acceptance gate.
- The pending fix waits up to five seconds for readback to show no matching sessions. It preserves unrelated PPP sessions, leaves an uncertain account disabled and revoking, and permits cleanup retry. Regression tests cover delayed readback and timeout/retry behavior.
- Operator identities, hostnames, addresses, credentials, and detailed private runtime output remain outside this repository.

## Acceptance record

- [x] On checkpoint `e5fd035a98739e609d58d52a7a3598badfaf9ee0`, `cargo fmt --all -- --check`, `cargo test --all-targets --locked` (94 tests), Clippy with warnings denied, `node --check static/app.js`, and `git diff --check` pass.
- [x] v2.9.6 canary acceptance covered owner setup/login, client creation/login, profile download, and client deletion with cleanup.
- [x] OpenVPN Community 2.7.10 completed a profile-based protocol handshake and reached `Initialization Sequence Completed` with a null device.
- [x] OpenVPN Community 2.7.10 is installed in the Windows acceptance VM with DCO and TAP adapters available.
- [x] The revocation timing fix passes all 97 tests, formatting, Clippy with warnings denied, JavaScript syntax, and whitespace checks locally. This is source validation, not acceptance of a newly deployed image.
- [ ] In each operator deployment, confirm that the portal and Redis start on boot and that `/readyz` reports SQLite, Redis sessions, and RouterOS connectivity ready.
- [ ] Complete a full data-plane client tunnel test from a client with a usable TUN/Wintun interface and verify the active RouterOS session and post-revocation reconnect failure.
- [ ] Review the responsive UI in desktop and mobile browsers.
- [ ] Verify public TLS and direct CDN-to-MikroTik origin health in each operator's deployment environment.

## v2.9.8 rollout

- [x] Pin the published digest in both deployment definitions.
- [x] Verify and deploy the exact immutable digest on the RB5009 RouterOS production container; verify Linux/ARM64 runtime identity.
- [x] Record the RouterOS image identity and verify public health, readiness, and rendered header.
- [ ] Complete v2.9.8 authenticated client/profile and tunnel acceptance.

The OpenVPN CLI handshake validates protocol negotiation and authentication. The null device does not create a client network interface, so it does not prove a full data-plane tunnel.

## Generic clone configuration

Each operator supplies their own owner email, portal hostname, VPN hostname, RouterOS access, address pool, and network policy through private deployment configuration. The repository has no production domain, router address, certificate, or private deployment evidence. Redis, RouterOS access, setup tokens, CA roots, and TLS keys remain outside Git and images.

The repository does not configure operator-specific DNS or CDN rules. Direct RouterOS deployments install their chosen portal certificate and route only the portal hostname to the MikroTik listener.
