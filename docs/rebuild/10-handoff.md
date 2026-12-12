# Rebuild handoff

## Project goal

Build a simple, polished, single-router MikroTik OpenVPN portal with secure owner and client login, user add/list/delete, password-authenticated OpenVPN Connect profiles, and live status. Keep the supplied WinBox-inspired look compact and intuitive. The deployment hostname and operator's VPN hostname belong in private configuration, not in this cloneable repository.

The public repository should let another operator clone the same app and configure their own domain, owner identity, router, Redis, and certificates. `OWNER_EMAIL` identifies the deployment owner. `OPENVPN_PUBLIC_HOST` is the public VPN hostname inserted in profiles and must match the RouterOS server certificate identity. The portal website hostname follows the operator's DNS/CDN and TLS configuration; direct RouterOS hosting must route that hostname to the MikroTik portal listener. App URLs remain relative.

## Repository and release checkpoint

- Canonical source: https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui
- Application baseline: `9b17776bf30c858935193f3d09edfc95ba233471` (PR #1115).
- Current image version: `v2.9.9`, Linux ARM64 manifest digest `sha256:ca3ede2d3a3a149eae0b6faf31c21766be6ae097e2d31f66d86c76ed9324ee95`.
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

- v2.9.9 passed real TAP data-plane, session status, deletion, and reconnect-rejection checks in both canary and production. Desktop, phone, and tablet views and validated public/direct-origin readiness were also checked. See the acceptance record for exact evidence and its limits.
- External-network OpenVPN Connect mobile acceptance also passed. RouterOS verified the phone's assigned address, AES-128-GCM encoding, and active hardware crypto over UDP; a read-only HTTP transfer reached the phone through its VPN address. The temporary account was then revoked, its session/PPP secret were confirmed absent, and both portal login and a fresh UDP VPN connection were rejected.
- The application image is unchanged: profiles use the read-back RouterOS cipher and transport. Operator-selected UDP/AES-128-GCM settings belong in private runtime configuration. Future operators must repeat their own acceptance checks.
- Windows OpenVPN Connect 3.9.0 also passed profile import, UDP/AES-128-GCM connection, tunnel-peer traffic, and reconnect rejection after revocation. Its disposable profile and saved credentials were removed.

Do not add private production status, domains, router addresses, credentials, certificate material, or other operator-specific evidence to this handoff.
