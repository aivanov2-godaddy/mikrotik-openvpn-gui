# Task 09 — Acceptance and current state

## Acceptance checklist

- [x] Two required services exist on the RB5009: the portal and private Redis, both ARM64, running, and set to start on boot.
- [x] RouterOS-side `/healthz` and `/readyz` checks confirm the portal is reachable and SQLite plus Redis are ready.
- [x] `cargo fmt --all`, `cargo test --locked` (85 tests), Clippy with warnings denied, `node --check static/app.js`, and `git diff --check` pass for the current local changes.
- [x] Create and verify the project RouterOS OVPN listener, client pool, and PPP profile by exact GET readback; use only the selected LAN route and no new firewall/NAT rules.
- [x] The current host can open the configured TCP OVPN listener; independent external-device profile import and connection remain pending.
- [ ] Browser and mobile UI checks pass.
- [ ] Owner setup/login/logout and client username/email login pass on the deployed version.
- [ ] Add a client, download/import its profile, and connect from an external network; verify the exact active session on RouterOS.
- [ ] Delete that client and verify the session is disconnected and the credentials cannot reconnect.
- [ ] Publish one immutable ARM64 digest from the reviewed source revision and verify the RouterOS pull reports the same image identity.
- [ ] Complete canary acceptance before promoting that exact digest to production.
- [ ] Recheck public portal TLS/proxy health without changing unrelated Cloudflare or reverse-proxy configuration.
- [ ] Upload the reviewed source tree to the canonical GitHub repository with commits and PRs attributed only to the repository owner.

## Generic clone configuration

Each operator supplies their own owner email, portal hostname, VPN hostname, RouterOS access, address pool, and network policy through deployment configuration. The repository has no production domain, router address, certificate, or private deployment evidence. Redis, RouterOS access, setup tokens, and TLS secrets remain outside Git and images.

## Current worktree and live router

The source changes are in the local `fix/routeros-single-record-responses` worktree and are not yet published or deployed. The router has the two required project containers and reports both ready; no third database container is required because SQLite is embedded in the portal and persisted on its volume. The project OVPN listener, pool, and PPP profile are now configured and read back successfully. No OVPN client has completed acceptance yet.

The current build host can compile/test Rust but does not have Docker Buildx installed. The immutable ARM64 image and canary/production promotion are not yet verified for this source revision. The configured public portal hostname currently returns Cloudflare HTTP 525, so its existing proxy TLS path still needs repair without changing unrelated hosts.

Ruflo MCP calls currently return `Transport closed`, so this turn has no Ruflo recommendation, memory result, route, task-start record, or swarm evidence. Direct repository, test, and RouterOS checks are continuing without enabling a background worker.
