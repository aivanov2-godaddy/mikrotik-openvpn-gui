# Rust rebuild: product plan

## Goal

Build a small, working Rust portal that an operator can clone and configure for one MikroTik router. The operator chooses the owner email and portal hostname; the app manages VPN clients and live status. Each client can sign in with username or email and password and download their own OpenVPN Connect profile for Windows, macOS, Android, or iPhone/iPad.

## User experience

- Keep the portal hostname deployment-specific. Configure DNS, TLS, and proxy routing outside the application; do not bake an operator's domain into the repository.
- Set the owner login email through the `OWNER_EMAIL` deployment setting and the password during first-run setup.
- Client login uses the credentials set when the owner creates that VPN user.
- The owner has one clear Users screen with Add and Delete actions, live RouterOS status, and direct profile downloads.
- Delete confirmation names the exact account. Success appears only after RouterOS confirms the change.
- The client view exposes only that client's profile and connection status.
- Use a responsive, accessible UI with clear loading, success, and error messages.

## Architecture

- Rust stable, Axum/Tokio web service, SQLx with persistent SQLite, Argon2id password hashes, and server-side sessions backed by a private Redis service deployed alongside the portal.
- A typed RouterOS REST client uses HTTPS certificate verification and a pre-existing, already-authorized RouterOS identity. Never create an account.
- RouterOS remains authoritative for server configuration, VPN users, certificates, and live sessions. SQLite stores only website auth hashes, profile metadata, and UI settings. Redis holds ephemeral sessions, rate limits, and live-event coordination only.
- The container can configure OpenVPN after RouterOS has created and started the container. RouterOS must bootstrap the container definition, VETH, mounts, and host networking first; provide this as one documented/importable step.
- Backend setup is restart-safe and limited to named project-owned objects. Inspect current RouterOS state first, show a plan, apply only the reviewed delta, and read every result back.
- Do not rely on Cloudflare Access for application identity. Preserve the existing Cloudflare and Nginx Proxy Manager configuration while rebuilding the portal; first-party owner/client login is still required.

## Visual direction

- Use a restrained MikroTik RouterOS/WebFig visual language: compact utility header, clear navigation, crisp gray surfaces, and a small red accent.
- Keep the portal much simpler than RouterOS itself. The first screen has one clear sign-in action; the owner view focuses on one Users page with a prominent Add user action and readable status.
- Use consistent, purposeful inline SVG icons paired with text labels. Avoid decorative glyphs, crowded menus, marketing illustrations, and unverified live-state claims.
- Use each operator's configured portal hostname in DNS, TLS, and proxy settings. Keep the public OpenVPN transport hostname separate and verify it before generating profiles.

## Work order

1. Rust toolchain, project skeleton, API contract, persistent data model, and CI.
2. Owner/client login, sessions, CSRF, password hashing, and rate limits.
3. RouterOS REST adapter and read-only inventory of backend prerequisites.
4. Idempotent OpenVPN backend plan/apply/readback for the RB5009.
5. Add/list/delete VPN users with compensation and exact readback.
6. Issue unencrypted, validated `.ovpn` profiles and client-only download access.
7. Polish owner/client pages, mobile layouts, accessibility, and live events.
8. Build and test ARM64 image; stage to canary; test real clients; promote exact accepted digest to production.

## Out of scope

- Multi-tenancy, complex roles, bulk actions, analytics, compliance exports, and legacy operator-console features.
- Unrelated Nginx Proxy Manager or Cloudflare changes.
- RouterOS account creation or Redis password rotation.

## Historical checkpoint — initial implementation (2026-12-11)

The checkpoint below records the first local implementation before the current device-profile work. For current implementation and release evidence, see [acceptance and current blockers](./09-acceptance-and-current-blockers.md).

- Goal tracker: active in this chat; objective is the Rust rebuild.
- Tracking issue: [#1077](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1077), open.
- GitHub main was reset to empty root commit 46b25769b7149f4adec211c7ef20fb4249993bf2; remote branches and tags were deleted. GitHub-hosted pull-request snapshots remain under read-only refs/pull/*.
- Local worktree: C:\Users\Administrator\.codex\worktrees\vpn-gui-rebuild\mikrotik-openvpn-gui, branch history-reset-20261210.
- Rustup, stable rustc 1.100.1, Cargo 1.100.1, and Visual Studio 2022 C++ Build Tools 14.44.35207 are installed.
- The Rust service has persistent SQLite migrations, Redis-backed server sessions, one-time owner setup, Argon2id password hashing, CSRF validation, login rate limiting, health/readiness endpoints, and owner/client sign-in.
- The UI has a compact MikroTik-inspired sign-in page and a role-aware signed-in state with sign-out. Owner view polls live RouterOS inventory every 15 seconds after sign-in; clients cannot access the owner endpoint.
- An HTTPS-only RouterOS REST adapter and allowlisted read-only inventory response are implemented. It reads router details, OVPN server configuration, active OVPN sessions, and a narrow PPP-secret projection that excludes the password field. The UI lists VPN users and their enabled/active states with safe text rendering. No RouterOS connection has been verified from this VM because the runtime credentials/CA are not configured here.
- Owner-only client add/delete is implemented using pending/active/revoking states, OVPN-only PPP secrets, operation markers, exact RouterOS ID readback, compensation and retry handling. The UI includes an Add user form and exact-name delete confirmation, and only exposes Delete for an exact local-to-router account match. A client-only live status endpoint returns only the authenticated client's own connection state and uptime. 13 tests use a local mock REST server; live RouterOS behavior is unverified.
- A non-root, multi-stage ARM64-ready Dockerfile and runtime/secrets guidance are present. They have not been built because this VM has no Docker/Buildx or installed Linux ARM64 Rust target.
- A build-only GitHub Actions workflow now targets GitHub's ubuntu-24.04-arm runner and checks the resulting image architecture. It does not publish an image and has not run from this unpushed worktree.
- API request bodies are capped at 16 KiB before JSON deserialization.
- cargo fmt --all, cargo test (13 tests), Clippy with warnings denied, node --check static/app.js, GitHub workflow YAML parsing, gitleaks, and cargo build --release --locked pass on this source checkpoint. The release build target was Windows x64; the ARM64 image is validated by GitHub Actions but has not been published.
- Ruflo tools are available. Recommend/routing/task hooks ran; memory search returned pending trajectory items and unknown provenance, so no durable implementation pattern is claimed. Ruflo health reports memory/config degraded (not initialized), MCP healthy, swarm unknown; policy is legacy with no rules and a valid ledger. Do not initialize memory/config or optional workers without need.
- Previous read-only WinBox inspection reported RB5009UPr+S+, ARM64, RouterOS 7.25.3, and no containers. Recheck before operational action.
- A historical public health check returned HTTP 525 before the portal origin listener was deployed. Treat it as stale and recheck the owner-configured portal URL after deployment.
- Current VM inspection found no Redis service/listener on localhost:6379 and no runtime REDIS_URL. RouterOS API URL, identity, and CA are also absent from this process environment. No credentials were discovered or requested.
- No authorized RouterOS write identity, verified RouterOS connection, canary image, production digest, or real client acceptance is established.
## Definition of complete

Owner/client login, add/list/delete, profile import, and post-delete rejection all work against RouterOS. Profiles connect from a disposable client and RouterOS records the session. Live status updates work without refresh. A tested immutable ARM64 digest passes canary acceptance before production promotion. Production digest and health are read back and confirmed.
