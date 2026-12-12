# Task 09 — Acceptance and current state

## Release checkpoint

- Application baseline: commit `336856c982be77e19b84af535b723306c305b3f6` (PR #1109), including the larger desktop/tablet/mobile type scale.
- GHCR image tag `v2.9.6` resolves to the Linux ARM64 manifest digest `sha256:b3a65eb15689e15f40dda2d844d7a435d4ab6aa69913b99e952040052d017329`.
- GitHub Actions run 48900034312 published the image from the tagged `main` commit successfully.
- The deployment definitions create two services: the portal and private Redis. SQLite is embedded in the portal and persists on `/data`, so no SQL container is required.
- Runtime domains, owner details, RouterOS access, Redis credentials, and TLS material belong to the operator's deployment environment and must not be committed here.

## Acceptance record

- [x] `cargo fmt --all`, `cargo test --locked` (85 tests), Clippy with warnings denied, `node --check static/app.js`, and `git diff --check` pass for the release source.
- [x] Canary acceptance covered owner setup/login, client creation/login, profile download, and client deletion with cleanup.
- [x] OpenVPN Community 2.7.10 completed a profile-based protocol handshake and reached `Initialization Sequence Completed` with a null device.
- [x] OpenVPN Community 2.7.10 is installed in the Windows acceptance VM with DCO and TAP adapters available.
- [ ] In each operator deployment, confirm that the portal and Redis start on boot and that `/readyz` reports SQLite, Redis sessions, and RouterOS connectivity ready.
- [ ] Complete a full data-plane client tunnel test from a client with a usable TUN/Wintun interface and verify the active RouterOS session and post-revocation reconnect failure.
- [ ] Review the responsive UI in desktop and mobile browsers.
- [ ] Verify public TLS and direct CDN-to-MikroTik origin health in each operator's deployment environment.

The OpenVPN CLI handshake validates protocol negotiation and authentication. The null device does not create a client network interface, so it does not prove a full data-plane tunnel.

## Generic clone configuration

Each operator supplies their own owner email, portal hostname, VPN hostname, RouterOS access, address pool, and network policy through private deployment configuration. The repository has no production domain, router address, certificate, or private deployment evidence. Redis, RouterOS access, setup tokens, CA roots, and TLS keys remain outside Git and images.

The repository does not configure operator-specific DNS or CDN rules. Direct RouterOS deployments install their chosen portal certificate and route only the portal hostname to the MikroTik listener.
