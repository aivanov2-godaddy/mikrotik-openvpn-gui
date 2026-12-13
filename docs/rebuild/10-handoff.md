# Rebuild handoff

## Project goal

Build a simple, polished, single-router MikroTik OpenVPN portal with secure owner and client login, user add/list/delete, password-authenticated OpenVPN Connect profiles, and live status. Keep the supplied WinBox-inspired look compact and intuitive. The deployment hostname and operator's VPN hostname belong in private configuration, not in this cloneable repository.

The public repository should let another operator clone the same app and configure their own domain, owner identity, router, Redis, and certificates. `OWNER_EMAIL` identifies the deployment owner. `OPENVPN_PUBLIC_HOST` is the public VPN hostname inserted in profiles and must match the RouterOS server certificate identity. The portal website hostname follows the operator's DNS/CDN and TLS configuration; direct RouterOS hosting must route that hostname to the MikroTik portal listener. App URLs remain relative.

## Repository and release checkpoint

- Canonical source: https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui
- Application baseline: `db32bd2d451a41d3eb18b7cb50eed43a813a788a` (PR #1123).
- Current image version: `v2.9.13`, Linux ARM64 manifest digest `sha256:b5901ca1a033fb821e252b1137544b668fe292383b4fca3f94702c43e43ec3a1`.
- Issue #1077 tracks the rebuild. Keep commits and pull requests attributed to the repository owner.
- The deployment contains a portal service and private Redis service. SQLite runs inside the portal and persists on `/data`; do not add a separate SQL container.

## Deployment and safety requirements

- Keep RouterOS as source of truth for VPN users, certificates, server settings, and active sessions. Do not create RouterOS accounts as a shortcut.
- Use persistent SQLite metadata and a private Redis session service. Keep Redis credentials, RouterOS settings, setup tokens, CA roots, TLS keys, and profile-encryption keys out of Git, logs, images, and shared Ruflo memory.
- Preserve each operator's DNS, proxy, firewall, and RouterOS settings unless that operator explicitly requests a related change. Configure deployment values privately.
- The complete source tree belongs in the canonical repository; the router downloads the accepted ARM64 image from GHCR. Never deploy a mutable tag or manual file copy.
- Merge only after required checks pass. Deploy an immutable digest to the canary only after checks pass; promote that exact digest after disposable-client acceptance and verified rollback readiness. Read back the running digest and health before reporting success.
- Do not claim production readiness until RouterOS server/pool/profile setup, client profile authentication and connection, account revocation, live status, ARM64 image pull, and production health have been verified.
- Optional certificate-per-device issuance/revocation is a separate capability and requires its own RouterOS/CRL acceptance.

## Completed acceptance

- v2.9.11 adds live owner-only CPU percentage, used/total RAM with percentage, and uptime beside the router model/version. It reuses the 15-second inventory refresh, wraps without clipping on phone/tablet browser viewports, and rejects owner poll results from an older portal view after sign-out or another sign-in.
- The 101 source tests, JavaScript delayed-response checks, responsive browser review, immutable ARM64 publication, canary/production resource validation, real TAP traffic, and revocation/reconnect-rejection gates passed. The visible production footer updated automatically, and production assets match the reviewed source. The previous accepted release is retained stopped for rollback.
- v2.9.10 passed ready-import profile download, real TAP traffic, live status, deletion, and reconnect rejection on both canary and production. The profile supplies only the signed-in client's verified username/password; the manual-login GET remains available. The file contains a readable password and must be kept private.
- The ready-import format connected on the operator's Pixel and Windows OpenVPN Connect. macOS/iOS/Linux support was reviewed against the shared parser and maintained clients; physical macOS/iOS tests remain outside this acceptance record.
- The enlarged download button, 18px body text, and responsive layouts were reviewed at 320px, 390px, 768px, and 1440px. Production static assets match the reviewed source. The sign-in card markup, Workspace logo, and Ocean Haze background remain intact.
- The accepted ARM64 digest and runtime identity, non-root user, start-on-boot, public/direct-origin readiness, existing-account profile generation, and stopped previous-release rollback copy were verified. See the acceptance record for exact evidence and its limits.
- v2.9.9 passed real TAP data-plane, session status, deletion, and reconnect-rejection checks in both canary and production. Desktop, phone, and tablet views and validated public/direct-origin readiness were also checked. See the acceptance record for exact evidence and its limits.
- External-network OpenVPN Connect mobile acceptance also passed. RouterOS verified the phone's assigned address, AES-128-GCM encoding, and active hardware crypto over UDP; a read-only HTTP transfer reached the phone through its VPN address. The temporary account was then revoked, its session/PPP secret were confirmed absent, and both portal login and a fresh UDP VPN connection were rejected.
- The v2.9.9 image remained unchanged during those transport checks: profiles use the read-back RouterOS cipher and transport. Operator-selected UDP/AES-128-GCM settings belong in private runtime configuration. Future operators must repeat their own acceptance checks.
- Windows OpenVPN Connect 3.9.0 also passed profile import, UDP/AES-128-GCM connection, tunnel-peer traffic, and reconnect rejection after revocation. Its disposable profile and saved credentials were removed.

Do not add private production status, domains, router addresses, credentials, certificate material, or other operator-specific evidence to this handoff.

## v2.9.13 accepted handoff

The new source is `db32bd2d451a41d3eb18b7cb50eed43a813a788a` (PR #1123). Publisher run 49045932566 passed and the independently checked ARM64 manifest is `sha256:b5901ca1a033fb821e252b1137544b668fe292383b4fca3f94702c43e43ec3a1`, config `9a8a86825e5d6575dbeeb9fade737848721c8c21ee42602dee38a912a9d64d3e`.

This release adds owner-only cumulative WAN Tx/Rx Bytes between RAM and Uptime. Each counter uses decimal GB with two decimals and switches to TB at 1,000 GB. Operators select an exact, case-sensitive RouterOS interface name through private `ROUTEROS_WAN_INTERFACE` configuration; interface comments are not identifiers. Unset, missing or invalid readings remain unknown. The existing inventory refresh and responsive layouts are retained.

It also fixes Redis recovery after an established connection closes, using capped reconnect backoff with finite command deadlines and queue capacity. Real dedicated-service restart/lost-store recovery, durable-account portal restart, RouterOS API recovery, live counter readback and tunnel/revocation checks passed on the canary. The subsequent 30-minute soak completed 120 samples with no unexpected HTTP results or restarts. The exact image then passed production profile/traffic/status/WAN/revocation acceptance, validated public/direct TLS readiness and tagged-source asset checks. Both deployment definitions pin that digest. The previous accepted image is retained stopped for rollback; the temporary canary was removed while preserving the production cache. Production Redis was not interrupted. See the acceptance and security records for measured results and remaining limits.

A parser test fixture uses a documentation-only address. That edit is inside `#[cfg(test)]`; release logic before the test module is unchanged and the focused fixture test passed. It does not change the accepted application artifact or its recorded revision.
