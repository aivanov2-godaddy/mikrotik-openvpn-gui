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

## Current verified checkpoint — 2026-12-11

- Branch `history-reset-20261210` at `a2ecfb7` is pushed to the canonical repository. Draft PR [#1086](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/pull/1086) is open from that branch; its author is `aivanov2-godaddy` (Alexander Ivanov). All branch commits use Alexander Ivanov's configured GitHub identity.
- Required CI on `a2ecfb7` passed: “Format, lint, and test” and “Build linux/arm64 image”. The ARM64 build check builds and inspects an image artifact but does not publish it to GHCR. No release image has been published, and the draft PR is not merged.
- The implemented local slice includes owner/client auth, Redis-backed sessions, persistent SQLite metadata, owner-only RouterOS inventory, OVPN PPP secret add/delete with exact marker/ID readback and compensating behavior, immutable-account-bound status polling, and `GET /api/me/devices`. Clients see only their own active-account device IDs/names/states/timestamps; the endpoint omits RouterOS certificate identifiers/fingerprints and profile material. Account deletion is blocked before RouterOS access until every owned device is verified revoked. The WinBox-inspired responsive UI has owner Overview/VPN users navigation and a compact client device table. A synthetic loopback browser preview at 345px showed the connection and device table without horizontal overflow or console errors. Profile issuance/download, certificate revocation, physical-device acceptance, and live RouterOS behavior remain incomplete.
- The user reaffirmed that the portal should follow the supplied WinBox reference: compact dark layout, blue highlights, icon-led navigation, tabs and a simple, intuitive control surface. Keep these cues focused on VPN management rather than reproducing unrelated router menus.
- The current source adds migration `0003_vpn_device_lifecycle.sql`, which moves device ownership to immutable account IDs and adds pending/active/revoking/revoked state plus an operation marker. A seeded legacy-device migration check passed with a clean foreign-key check. No profile API, certificate operation, or RouterOS mutation is claimed by this schema step.
- The current source also exposes `GET /api/me/devices`, limited to the active account in the signed-in client session; its response omits certificate IDs/fingerprints and profile bytes. The client UI shows a compact device table and an empty state. Issue/download/revoke flows remain incomplete.
- Deleting a VPN account now stops before RouterOS access if any owned device is pending, active, or revoking. The owner must first have every device in verified `revoked` state; mock coverage confirms the account and RouterOS remain unchanged when this guard blocks deletion.
- The local profile validator is implemented in `src/profile.rs` and uses bounded, zeroizing profile buffers, rejects encrypted private keys, parses CA/client certificate PEM, and requires a cryptographic certificate/private-key match. Its key/certificate fixtures are synthetic and test-only. It is not connected to RouterOS export or an HTTP endpoint. Current local source passes 21 Rust tests and Clippy with warnings denied; these latest changes have not yet been pushed or run through GitHub CI.
- Latest CI covers the checked-in Rust format/lint/tests and the architecture of the build output. The ARM64 build check does not publish an image. Local validation does not replace mobile-client acceptance or a published artifact.
- Fresh environment inspection this turn found `ROUTEROS_URL`, `ROUTEROS_USERNAME`, `ROUTEROS_PASSWORD`, `ROUTEROS_CA_CERT`, and `REDIS_URL` unset, with no listener on local TCP 6379. The RouterOS API cannot be authenticated from this VM, and no existing Redis endpoint has been rediscovered. Do not create RouterOS accounts or rotate Redis credentials to work around this.
- Read-only WinBox inspection in the current VM confirms the connected target is the RB5009UPr+S+, ARM64, RouterOS 7.25.3, and its Container list is empty. The app still has no RouterOS REST URL/identity/CA configured; no router setting was changed.
- A separate read-only WinBox check returned zero rows for `/interface ovpn-server server`; no RouterOS state was changed. The portal now fails closed before local reservation or PPP mutation unless the server inventory contains exactly one enabled named server with client-certificate enforcement. This is code/test behavior only and does not resolve live setup.
- Fresh public health probe to `https://vpn.wanted.sx/healthz` returned HTTP 525. No Cloudflare, DNS, NPM, canary, or production settings were changed.
- MikroTik's current public CLI reference documents the `export-client-configuration` command inputs and a read-only `progress` argument; the RouterOS REST reference documents invoking commands and reading/removing files. Public docs surfaced here are version 7.26, while the target's previously observed version is 7.25.3. Exact target-version command output, generated filename, required policies, client-certificate creation/export steps, and cleanup behavior still need verification on a safe test target or the actual router with its existing authorized identity. No profile export flow is implemented or exercised against the live router.
- Ruflo autopilot is enabled (`maxIterations=7`, `timeoutMinutes=420`) but the latest status shows zero tasks and zero iterations. Ruflo health reports missing memory/config stores, while the MCP is reachable; a previously spawned researcher did not complete. This does not establish autonomous execution. Do not initialize unrelated stores or add API credentials as a workaround.
- The production hostname remains exactly https://vpn.wanted.sx. Remaining gates include verified RouterOS access and setup, profile issuance/import/connect acceptance, browser/mobile UI review, a published immutable GHCR ARM64 digest, RouterOS pull and digest readback, canary acceptance, real client acceptance, and production health on that same digest.
