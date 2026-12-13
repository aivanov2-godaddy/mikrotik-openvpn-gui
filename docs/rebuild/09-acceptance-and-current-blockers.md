# Task 09 — Acceptance and current state

## Historical v2.9.8 checkpoint

- Current repository checkpoint: commit `e5fd035a98739e609d58d52a7a3598badfaf9ee0` on `main` (PR #1114), based on application commit `7e5e61fc16742f525ccf46c52e45c8e6556f5f64` (PR #1113). The workspace label contains the OpenVPN logo; the Ocean Haze background remains enabled.
- GHCR image tag `v2.9.8` resolves to the Linux ARM64 manifest digest `sha256:fa43d337c056e8a0cf47fe976e4cae499816f3197ba92966cefe78ff513a4b62`.
- GitHub Actions run 48912658105 published the image from the tagged `main` commit successfully.
- At that checkpoint both deployment definitions pinned the portal to that immutable digest. The RouterOS App definition maps host port `2053` to container port `8443`, keeps Redis private, persists `/data`, and uses `unless-stopped` restart policy. SQLite is embedded in the portal, so no SQL container is required.
- Runtime domains, owner details, RouterOS access, Redis credentials, and TLS material belong to the operator's deployment environment and must not be committed here.

## Visual invariant

- Keep the user-provided sign-in card unchanged. Header/logo work belongs in the top bar and Workspace control; do not alter the sign-in card markup or its `.login-card`, `.signin-form`, and field styling without a new user direction.

## Historical v2.9.8 acceptance observation (2026-12-12)

- v2.9.8 was verified running as Linux/ARM64 on the target router with its published immutable image identity. Public and direct-origin readiness checks passed with TLS certificate verification enabled. Both portal and private Redis have start-on-boot enabled.
- Owner login, disposable client creation/login, authorization isolation, and password-only profile download passed. OpenVPN Community 2.7.10 established a real TAP tunnel, received an address, and exchanged packets with the tunnel peer; RouterOS and the portal both reported the active session.
- Active-client deletion exposed a timing defect: RouterOS acknowledged disconnect before the session disappeared, so the portal's immediate readback returned `vpn_user_disconnect_unverified`. Credentials were disabled, reconnect returned `AUTH_FAILED`, and a later delete retry completed cleanup. v2.9.8 therefore has not passed the complete acceptance gate.
- The pending fix waits up to five seconds for readback to show no matching sessions. It preserves unrelated PPP sessions, leaves an uncertain account disabled and revoking, and permits cleanup retry. Regression tests cover delayed readback and timeout/retry behavior.
- Operator identities, hostnames, addresses, credentials, and detailed private runtime output remain outside this repository.

## Historical acceptance record (through v2.9.8)

- [x] On checkpoint `e5fd035a98739e609d58d52a7a3598badfaf9ee0`, `cargo fmt --all -- --check`, `cargo test --all-targets --locked` (94 tests), Clippy with warnings denied, `node --check static/app.js`, and `git diff --check` pass.
- [x] v2.9.6 canary acceptance covered owner setup/login, client creation/login, profile download, and client deletion with cleanup.
- [x] OpenVPN Community 2.7.10 completed a profile-based protocol handshake and reached `Initialization Sequence Completed` with a null device.
- [x] OpenVPN Community 2.7.10 is installed in the Windows acceptance VM with DCO and TAP adapters available.
- [x] The revocation timing fix passes all 97 tests, formatting, Clippy with warnings denied, JavaScript syntax, and whitespace checks locally. This is source validation, not acceptance of a newly deployed image.
- [ ] In each operator deployment, confirm that the portal and Redis start on boot and that `/readyz` reports SQLite, Redis sessions, and RouterOS connectivity ready.
- [ ] Complete a full data-plane client tunnel test from a client with a usable TUN/Wintun interface and verify the active RouterOS session and post-revocation reconnect failure.
- [ ] Review the responsive UI in desktop and mobile browsers.
- [ ] Verify public TLS and direct CDN-to-MikroTik origin health in each operator's deployment environment.

## Historical v2.9.8 rollout

- [x] Pin the published digest in both deployment definitions.
- [x] Verify and deploy the exact immutable digest on the RB5009 RouterOS production container; verify Linux/ARM64 runtime identity.
- [x] Record the RouterOS image identity and verify public health, readiness, and rendered header.
- [ ] Complete v2.9.8 authenticated client/profile and tunnel acceptance.

The OpenVPN CLI handshake validates protocol negotiation and authentication. The null device does not create a client network interface, so it does not prove a full data-plane tunnel.

## v2.9.9 accepted image (2026-12-12)

- Application source: `9b17776bf30c858935193f3d09edfc95ba233471` on `main`, merged through PR #1115 with commits attributed to the repository owner.
- Publisher run 48923950027 passed all source gates and published Linux/ARM64 manifest `sha256:ca3ede2d3a3a149eae0b6faf31c21766be6ae097e2d31f66d86c76ed9324ee95`. Its config/image identity is `f184d9ad28ff213d62d8b0f2e9396cdf543c61f8f4abf22e0282f5919fc1dc46`.
- An isolated canary database passed owner setup/login, client creation/login, authorization isolation, and password-only profile download. A real Windows TAP tunnel received an address and exchanged packets with the router; RouterOS session and traffic counters confirmed the connection.
- Canary deletion completed in 0.8 seconds. Its old portal session and new portal login were denied, and both automatic and fresh VPN reconnects returned `AUTH_FAILED`. The PPP secret and session were confirmed absent.
- That exact digest was promoted to production. RouterOS image identity, ARM64 architecture, running state, and start-on-boot were read back. Private Redis remained running. The previous image is retained stopped for rollback; this release has no schema migration.
- Production repeated the same real tunnel test and revoked its disposable client in 0.53 seconds. Old portal access and VPN reconnects were denied; the disposable secret and session were confirmed absent.
- Public and direct-origin readiness checks returned HTTP 200 with certificate verification enabled. Desktop, 390px phone, and 768px tablet browser views were reviewed; static UI assets were unchanged by this release.
- The owner table's normal polling displayed the connected disposable client and removed its row after deletion without a page refresh.
- Official Docker Compose CLI validation confirmed RouterOS/TLS environment forwarding and the read-only secret mount. The full Compose stack was not started on this VM.
- Final mobile acceptance passed: the operator imported the profile into OpenVPN Connect and reported connection from a phone. RouterOS recorded a public caller outside the operator's WAN address, an assigned tunnel address, AES-128-GCM encoding, and `hw-crypto=true` on the active OVPN interface.
- The operator-requested UDP/AES-128-GCM combination was read back from RouterOS and emitted in a newly downloaded profile. A separate disposable Windows client negotiated the same combination, exchanged packets, and passed revocation/reconnect-rejection checks.
- The phone fetched a temporary read-only HTTP response through the VPN. The receiver verified the request came from that phone's assigned VPN address and sent 47 bytes successfully. The listener and its narrow temporary firewall rule were removed automatically.
- The mobile acceptance account was deleted in 1.61 seconds. Its RouterOS PPP secret and active session were confirmed absent, old/new portal access was denied, and a fresh UDP connection with the revoked credentials returned `AUTH_FAILED`.
- Windows OpenVPN Connect 3.9.0 imported a newly downloaded profile and connected over UDP/AES-128-GCM. RouterOS and Windows agreed on the assigned tunnel address, and tunnel-peer packet exchange passed. Deletion completed in 1.73 seconds; the secret/session disappeared, old/new portal access was denied, and Connect's reconnect reported authentication failure. The temporary profile and saved credentials were removed.
- Operator hostnames, addresses, identities, credentials, and detailed private logs are excluded from this record.

The v2.9.9 acceptance gates are complete. Historical unchecked v2.9.8 items above describe that earlier checkpoint and do not supersede this record. Each new operator must repeat deployment-specific acceptance with their own configuration.

## v2.9.10 accepted image (2026-12-12)

- Application source: `9f04db31df3497fecf255d80f96f890c20d3fee1` on `main`, merged through PR #1118 with owner attribution. The source tree matches the locally reviewed implementation.
- Publisher run [49024321492](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/49024321492) passed all source gates and published Linux/ARM64 manifest `sha256:2ef73debe94af68c72aa06c23ed7cb0b077102abc60315bb45ca8b9d2d4c16e1`. Its config/image identity is `8b2028f4877b56f49a2cab1cfb51b95b37d615c110ae94e9ac0d6ce0ead9b79a`; the OCI revision label matches the application source. Both deployment definitions pin this digest.
- All 100 source tests, formatting, Clippy with warnings denied, JavaScript syntax, CodeQL, and the Linux/ARM64 build passed.
- The authenticated, CSRF-protected client POST downloads a private/no-store attachment containing only that active account's verified credentials. GET still downloads without saved credentials. Both variants and client/owner authorization isolation passed on the actual canary and production image.
- In both environments, OpenVPN Community 2.7.10 established a real TAP tunnel using only the downloaded inline profile, with no separate username/password arguments or file. Assigned addresses, tunnel-peer traffic, portal status, and independent RouterOS sessions passed. AES-128-GCM and active hardware crypto were read back.
- Active-client deletion completed in 1.61 seconds on the canary and 1.56 seconds on production. Each disposable PPP secret/session disappeared, old and new portal access returned 401, and both automatic and fresh VPN reconnections returned `AUTH_FAILED`.
- The exact accepted image runs non-root with start-on-boot enabled; Redis remains private and running. Public and direct-origin `/readyz` returned 200 with certificate verification enabled. A verified copy of the previous release is retained stopped for rollback; this release has no schema migration.
- The operator confirmed ready-import connection on a Google Pixel Android device and supplied Windows OpenVPN Connect's connected screen for the same profile format. Windows Connect imported that profile without credential arguments and classified it as autologin. macOS, iOS, and Linux compatibility was reviewed against the shared OpenVPN 3 parser and maintained Community clients; physical macOS/iOS tests were not performed. Older or third-party clients can use the manual-login download.
- Responsive views were reviewed at 320px, 390px, 768px, and 1440px. Body text is 18px; the primary download button is at least 96px tall with a 22–26px label. There was no page horizontal overflow. The supplied sign-in card markup, Workspace logo, and Ocean Haze background remain intact. Production HTML, CSS, and JavaScript match the reviewed source byte-for-byte.
- An existing account created before this release also downloaded its current verified inline credentials successfully. Its temporary acceptance account was then revoked, its old/new portal access denied, and its PPP secret/session confirmed absent.
- The downloaded profile contains a readable VPN password. The UI explains that it must be kept private. No account password is added to inventory/session JSON or a new recoverable application store.

These gates are complete for this release. Each operator must repeat deployment-specific acceptance with their own configuration and supported client versions.

## v2.9.11 accepted image (2026-12-12)

- Application source: `baa818994ea09191e0b9b78a976b0b5b6c1cd21a` on `main`, merged through PR #1120 with owner attribution. The merged source tree matches the locally reviewed implementation.
- Publisher run [49028178007](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/49028178007) passed all source gates and published Linux/ARM64 manifest `sha256:f369b28d7120dfda9268721fea7f494fe4faa6ff2d32ccdfcf47e8113762be1d`. Its config/image identity is `09b40ccaf08f97b6bb2c5f2977b4a9c1f997a82c4744662d878d8d6b03818eb0`. Manifest/config bytes were hashed independently, and the OCI revision matches the application source. Both deployment definitions pin this digest.
- All 101 Rust tests, formatting, Clippy with warnings denied, JavaScript syntax, CodeQL, and ARM64 build checks passed. Resource tests cover zero/full usage, missing readings, invalid CPU percentages, impossible memory pairs, and overflow.
- The owner-only inventory adds CPU load and memory totals from an explicit RouterOS resource allowlist. The footer displays CPU percentage, used/total RAM with percentage, and uptime beside the model/version through the existing 15-second refresh. Invalid or missing readings stay unknown; connection failure clears the resource readings.
- A portal-view generation guard rejects delayed owner responses, delayed JSON, stale 401s, and network errors after a view or session change. Deterministic JavaScript checks and independent read-only review passed. Client VPN status remains isolated from owner metrics.
- Browser viewport review at 320px, 390px, 768px, and 1440px found no horizontal overflow. Readings wrap as complete items. Production HTML, CSS, and JavaScript match the reviewed source byte-for-byte, and the live owner footer was observed changing automatically without a page reload.
- The actual canary and production image returned valid numeric resource readings, a memory capacity matching independent RouterOS readback, and a nonempty router uptime. Client access to owner inventory remained forbidden.
- Both images passed ready-import profile authentication without separate credential arguments, real TAP packet exchange, live VPN status, AES-128-GCM hardware crypto readback, private/no-store attachments, and manual-login fallback checks.
- Disposable-client deletion completed in 1.55 seconds on the canary and 1.57 seconds on production. PPP secrets/sessions disappeared, old and new portal access returned 401, and automatic/fresh VPN reconnects returned `AUTH_FAILED`.
- The exact accepted image runs non-root with start-on-boot and restart enabled. Public and direct-origin readiness passed with TLS validation. The previous accepted release is retained stopped for rollback; this release has no schema migration.

These release gates are complete. Operator configuration and private operational logs remain outside Git and images.

## v2.9.13 accepted image (2026-12-13)

- Source `db32bd2d451a41d3eb18b7cb50eed43a813a788a` was merged through [PR #1123](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/pull/1123). All eight source/ARM64 checks passed, including 110 Rust tests, 19 Node tests and the real isolated Redis regression. The uploaded and merged trees match the tested tree; authorship remains with the repository owner.
- [Publisher run 49045932566](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/49045932566) published manifest `sha256:b5901ca1a033fb821e252b1137544b668fe292383b4fca3f94702c43e43ec3a1`, config `9a8a86825e5d6575dbeeb9fade737848721c8c21ee42602dee38a912a9d64d3e`. Independent registry-byte hashing verified ARM64, non-root configuration and the source revision. An independent remote-image scan passed the same strict policy with nine reviewed high/critical occurrences retained and zero unreviewed blockers; the full raw inventory remains available.
- The owner footer adds one paired Tx/Rx Bytes item after RAM and before Uptime. Each counter uses decimal GB with two decimals, switching to TB at 1,000 GB. The optional exact interface setting is deployment configuration; absent or invalid readings remain unknown. The existing 15-second refresh rejects stale responses after account/view changes and overlapping requests.
- Browser fixture checks at 320px, 390px, 768px and 1440px found no horizontal overflow. Two actual canary inventory samples were bracketed by independent RouterOS reads of the selected interface counters. Client access to owner inventory remained forbidden.
- The canary passed inline-profile authentication without separate credential arguments, real TAP traffic, live status and manual-profile fallback. Independent RouterOS reads verified UDP, AES-128-GCM and active hardware crypto. Disposable-client deletion took 1.58 seconds; its PPP secret/session vanished, old/new portal access was denied, and automatic/fresh VPN reconnects returned `AUTH_FAILED`.
- The rejected v2.9.12 canary exposed a missing Redis reconnect policy. The corrected image passed real isolated Redis outage/restart recovery without restarting the application, persistent-session recovery, lost-session rejection/relogin and durable owner/client identity after a portal restart. RouterOS API interruption/recovery also passed and exports failed closed. Faults used a dedicated disposable Redis instance and the canary environment; production Redis was not interrupted.
- After the recovery tests, the exact canary completed 1,800.006 seconds of observation with 120 samples and 480 HTTP requests. All responses matched expectations; the maximum request duration was 480.57 ms. Mean router CPU was 6.775%, sampled router RAM peaked at 42.978%, and container cgroup memory-current peaked at 86,618,112 bytes, below the predetermined 128 MiB limit. The restart count stayed zero. These are bounded observations, not a process-RSS measurement or proof of no memory leaks.
- The exact tested digest passed production acceptance at 01:25 UTC: ready-import download, manual fallback, real TAP traffic, live status and two independently bracketed WAN counter samples. RouterOS confirmed UDP, AES-128-GCM and active hardware crypto. Deletion took 1.54 seconds; the secret/session disappeared, old and new portal access returned 401, and automatic/fresh VPN reconnects were rejected.
- Public and direct-origin readiness passed with TLS validation. Four served assets match the tagged source. Live owner-footer review at 320px, 390px, 768px and 1440px found no horizontal overflow. Both deployment definitions pin the accepted digest; the runtime is non-root with start-on-boot/restart enabled. The previous accepted image remains stopped for rollback. The temporary canary and its unique data/network were removed, while the production layer cache and rollback resources were preserved. Production Redis was not interrupted or reset.

## Generic clone configuration

Each operator supplies their own owner email, portal hostname, VPN hostname, RouterOS access, address pool, and network policy through private deployment configuration. The repository has no production domain, router address, certificate, or private deployment evidence. Redis, RouterOS access, setup tokens, CA roots, and TLS keys remain outside Git and images.

The repository does not configure operator-specific DNS or CDN rules. Direct RouterOS deployments install their chosen portal certificate and route only the portal hostname to the MikroTik listener.
