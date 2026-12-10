# Rebuild handoff

This rebuild is active in the current Codex chat and Ruflo MCP is available. If resuming in a different chat, attach/connect the repository workspace and use the details below:

> Continue the MikroTik OpenVPN portal rebuild in Rust. Keep the public production address exactly https://vpn.wanted.sx. Use Ruflo MCP for guidance, memory search, health/policy checks, routing, and task hooks: call guidance in recommend mode, search relevant memory (report no-match explicitly), inspect Ruflo health/policy, route work, and record task hooks. Do not invent Ruflo results.
>
> Repository: https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui. The repo was intentionally reset on 2026-12-10: `main` is empty root commit `46b25769b7149f4adec211c7ef20fb4249993bf2`; all user-managed remote branches and tags were deleted. GitHub's read-only PR refs remain. Issue #1077 is open and tracks the rebuild. Current local branch: `history-reset-20261210`.
>
> Build a simple, polished, single-router Rust OpenVPN portal for one MikroTik RB5009: owner login for `wanted@wanted.sx`, client login by username/email and password, add/list/delete users, importable OpenVPN Connect `.ovpn` profiles for Windows/macOS/Android/iPhone/iPad, and live status updates. Include an idempotent RouterOS OpenVPN backend setup after the smallest necessary reviewed RouterOS container bootstrap. RouterOS remains source of truth for users, certificates, server configuration, and sessions. Use persistent local storage for auth hashes/metadata and the existing private Redis without changing its password. Exclude multi-tenancy. Do not create RouterOS accounts. Preserve unrelated Nginx Proxy Manager and Cloudflare settings.
>
> Standing authorization: create issues and PRs; merge only PRs whose required checks pass; deploy tested immutable ARM64 images to the canary after checks pass, and promote the exact digest to production only after canary and disposable-client acceptance. Verify running digest and health before claiming completion. No manual refresh; preserve privacy, least privilege, exact readback, and safeguards for deletion. Do not rotate Redis credentials.
>
> Historical start-state notes: RB5009UPr+S+, ARM64, RouterOS 7.25.3, no containers; public checks returned 525 for `vpn.wanted.sx/healthz` and 502 for `vpn-dev.wanted.sx/healthz`. These observations are stale and must be rechecked. Preserve existing DNS, Cloudflare, and Nginx Proxy Manager configuration. The available inventory RouterOS identity is read-only. Redis location/service must be rediscovered.
>
> This Windows VM has rustup stable `rustc/cargo 1.100.1` and Visual Studio 2022 C++ Build Tools installed. Crate research on 2026-12-10: axum 0.8.9, sqlx 0.9.1, argon2 0.6.0, tower-sessions 0.15.0, tower-sessions-redis-store 0.17.0, reqwest 0.13.5, tower-http 0.7.1. Resolve, lock, and audit actual dependencies before relying on them.
>
> Do not include or request credentials in chat. Continue the active goal and update issue #1077 as verified milestones land. Start by inspecting the clean repo, `AGENTS.md`, Ruflo, GitHub, Rust toolchain, RouterOS, Redis, and deployment state. Do not claim successful creation or production service until live RouterOS and client checks pass.

This handoff intentionally excludes passwords, API keys, email codes, private reports, and private RouterOS data.
## Latest local implementation

- The Rust/Axum application and SQLite migration exist on history-reset-20261210.
- Auth includes one-time owner setup, Argon2id hashes, owner/client sign-in, server sessions in Redis, CSRF checks, and rate limiting.
- The sign-in UI is MikroTik-inspired and responsive; the authenticated UI distinguishes owner and client, supports sign-out, polls owner inventory, and clearly marks RouterOS/profile availability as unverified when checks fail.
- Owner-only VPN user add/delete is implemented with CSRF, local pending/active/revoking state, explicit OVPN-only RouterOS secrets, exact marker/ID readback, compensation and retry behavior. The owner UI now provides add and exact-name delete actions; 12 local tests cover the lifecycle against a mock REST server. No live router write was made.
- Owner-only read-only RouterOS inventory requests system resource, OVPN server settings, active OVPN sessions, and only name/service/profile/disabled/comment from PPP secrets over HTTPS with certificate validation. It returns an allowlisted projection without the password field or client IPs. Request bodies are capped at 16 KiB. Thirteen tests, formatting, Clippy, JavaScript syntax, workflow YAML parsing, secret scanning, and a locked Windows x64 release build passed on the latest source.
- Dockerfile and runtime guidance now describe a non-root ARM64-ready image with persistent SQLite at /data. The image is not built or deployed: Docker/Buildx is unavailable in this VM.
- A pull-request/main build-only workflow targets ubuntu-24.04-arm, builds linux/arm64, and verifies the image architecture. It never pushes; no run exists yet because the changes remain local.
- No RouterOS settings are configured in this VM, so live API, server state, and TLS trust remain unverified. No router writes or deployment occurred.
- Redis is required at startup, but REDIS_URL is unset and no local Redis service/listener on port 6379 was found. The existing private Redis location is still unknown.
- Ruflo is reachable but its memory and configuration components are degraded because they are not initialized. Search results were pending or unknown-provenance entries; no verified durable pattern was used. Do not initialize unrelated Ruflo components as a workaround.
- Ruflo autopilot is disabled with no queued checklist tasks and no recorded events; the agent health check showed the RouterOS specialist and researcher unhealthy. Do not claim unattended overnight work is running.
- Official MikroTik docs establish the export command inputs and file-read requirements, but the live RouterOS 7.25.3 generated filename, response semantics, and least-privilege permissions are unverified. Keep profile export disabled until verified against the actual router.
- Client connection state is now separately exposed at `/api/me/vpn-status`; it is tied to the immutable account ID, returns only the signed-in user's connected flag and uptime, and is polled every 15 seconds. Mock coverage passes; live RouterOS remains unverified.
- Requested publishing path is complete source in the canonical GitHub repo, CI-built ARM64 GHCR image with an immutable digest, then RouterOS pulling the verified artifact. Verify RouterOS 7.25.3's digest-pinning/readback semantics before relying on a `remote-image` digest reference; if it only accepts tags, use a unique commit tag and compare the read-back image identity to the registry artifact. Commit identity must remain Alexander Ivanov only. No source upload or router pull has happened yet.
- Remaining work includes live RouterOS verification, reviewed idempotent backend setup, validated client profiles, rendered UI acceptance, ARM64 canary, client acceptance, and exact-digest production release. The portal has not been deployed.
