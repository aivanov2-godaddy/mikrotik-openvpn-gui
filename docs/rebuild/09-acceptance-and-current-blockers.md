# Task 09 — Acceptance and current state

## Release checkpoint

- Application baseline: commit `b4e6346092092313a398415cd1f31000591ae5ef` (PR #1111), including the Ocean Haze animated background.
- GHCR image tag `v2.9.7` resolves to the Linux ARM64 manifest digest `sha256:514e81fcb553899850a23d0bfdaa5548f3bc19b1bb2a4b628d897b8e4a3af1ee`.
- GitHub Actions run 48909731197 published the image from the tagged `main` commit successfully.
- The deployment definitions create two services: the portal and private Redis. SQLite is embedded in the portal and persists on `/data`, so no SQL container is required.
- Runtime domains, owner details, RouterOS access, Redis credentials, and TLS material belong to the operator's deployment environment and must not be committed here.

## Acceptance record

- [x] `cargo fmt --all`, `cargo test --all-targets --locked` (94 tests), Clippy with warnings denied, `node --check static/app.js`, and `git diff --check` pass for the release source.
- [x] v2.9.6 canary acceptance covered owner setup/login, client creation/login, profile download, and client deletion with cleanup.
- [x] OpenVPN Community 2.7.10 completed a profile-based protocol handshake and reached `Initialization Sequence Completed` with a null device.
- [x] OpenVPN Community 2.7.10 is installed in the Windows acceptance VM with DCO and TAP adapters available.
- [ ] In each operator deployment, confirm that the portal and Redis start on boot and that `/readyz` reports SQLite, Redis sessions, and RouterOS connectivity ready.
- [ ] Complete a full data-plane client tunnel test from a client with a usable TUN/Wintun interface and verify the active RouterOS session and post-revocation reconnect failure.
- [ ] Review the responsive UI in desktop and mobile browsers.
- [ ] Verify public TLS and direct CDN-to-MikroTik origin health in each operator's deployment environment.

## v2.9.7 rollout

- [ ] Pin the published digest in both deployment definitions.
- [ ] Verify the exact digest on a RouterOS canary before production promotion.
- [ ] Complete v2.9.7 client acceptance and record the RouterOS image identity.

The OpenVPN CLI handshake validates protocol negotiation and authentication. The null device does not create a client network interface, so it does not prove a full data-plane tunnel.

## Generic clone configuration

Each operator supplies their own owner email, portal hostname, VPN hostname, RouterOS access, address pool, and network policy through private deployment configuration. The repository has no production domain, router address, certificate, or private deployment evidence. Redis, RouterOS access, setup tokens, CA roots, and TLS keys remain outside Git and images.

The repository does not configure operator-specific DNS or CDN rules. Direct RouterOS deployments install their chosen portal certificate and route only the portal hostname to the MikroTik listener.
