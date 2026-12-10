# Task 09 — Acceptance and blockers

## Acceptance checklist

- [ ] Rust tests and lint pass.
- [ ] Browser/mobile UI checks pass.
- [ ] Owner setup/login/logout and client username/email login pass.
- [ ] Duplicate add is rejected before RouterOS mutation.
- [ ] Add succeeds only after exact RouterOS readback and profile validation.
- [ ] Delete confirms target, revokes access, verifies absence, and preserves unrelated accounts.
- [ ] OpenVPN Connect import/connect works on Windows, macOS, Android, and iOS/iPadOS.
- [ ] Live status updates work without refresh.
- [ ] Client status is isolated to the signed-in client and updates while connected/disconnected.
- [ ] Tested immutable ARM64 digest passes canary acceptance.
- [ ] Complete source tree is pushed to the canonical GitHub repository with only the owner's verified commit identity.
- [ ] RouterOS pulls the same accepted ARM64 digest from GHCR; deployment does not use a mutable tag or manual file copy.
- [ ] Production runs the exact accepted digest and reports healthy.

## Historical blockers at project start

- RouterOS RB5009UPr+S+, ARM64, RouterOS 7.25.3; its container list is empty.
- `vpn.wanted.sx/healthz` returned 525; `vpn-dev.wanted.sx/healthz` returned 502.
- The available RouterOS inventory identity is read-only. User says do not create RouterOS accounts.
- Redis location and service availability need fresh inventory.
- Rustup stable and C++ build tools were available; crate lock/build validation was pending at that point.

## Current local checkpoint

- Rust formatting, all 13 unit tests, Clippy with warnings denied, JavaScript syntax, publish-workflow YAML parsing, secret scanning, and a locked Windows x64 release build pass on the current local source. GitHub Actions also built and verified the ARM64 image on the draft PR; it has not been published.
- Owner-only client add/delete is implemented with pending/active/revoking states, exact RouterOS marker and ID checks, readback, compensation for a lost create response, and immutable client session IDs. The responsive owner UI includes Add user and exact-name Delete actions. Mock RouterOS workflow tests cover create/delete, client role denial, username reuse without restoring old sessions, and compensation.
- The client now gets a 15-second refreshed connected/offline status with RouterOS session uptime. `/api/me/vpn-status` resolves the session's immutable account ID and returns only `connected` and `uptime`; mock tests verify that other client usernames never appear, clients cannot read owner inventory, and revoking accounts cannot keep polling status. This has not been validated against the live router.
- Owner-only RouterOS inventory endpoint is implemented but cannot be tested against a live router because its HTTPS URL, existing identity, and CA are not configured in this VM.
- ARM64 container recipe and deployment instructions exist, but Docker/Buildx is not installed here and the linux/arm64 image has not been built.
- A no-publish ARM64 container-build workflow was added for pull requests and main pushes. It has not run because these changes remain local.
- No local Redis service or listener on port 6379 was found, and REDIS_URL is unset. Redis location/service remains unknown.
- The only Ruflo component confirmed healthy is MCP. Memory/config are degraded, and two registered subagents could not provide a useful source review because no LLM provider was configured for one and the other requested external instance access.
- MikroTik's documented client-profile export needs certificate/key files and a RouterOS-side file read/cleanup path. Generated filename and minimum permissions are not established for this RB5009's RouterOS 7.25.3, so profile retrieval has not been implemented or exercised against the live router.
- Ruflo autopilot is currently disabled, its progress sources contain zero tasks, and its event log is empty. The agent health check reports RouterOS specialist and researcher agents unhealthy. There is no verified overnight execution loop in this environment.
- The production URL remains https://vpn.wanted.sx. No DNS, Cloudflare, NPM, canary, or production changes were made by this implementation.
- Requested release path is GitHub source → CI-built immutable GHCR ARM64 digest → RouterOS `remote-image` pull, with the production hostname unchanged. No source upload or router pull has happened yet.
