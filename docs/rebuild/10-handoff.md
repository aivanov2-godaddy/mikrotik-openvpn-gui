# Rebuild handoff

## Project goal

Build a simple, polished, single-router MikroTik OpenVPN portal with secure owner and client login, user add/list/delete, password-authenticated OpenVPN Connect profiles, and live status. Keep the supplied WinBox-inspired look compact and intuitive. The deployment hostname and operator's VPN hostname belong in private configuration, not in this cloneable repository.

The public repository should let another operator clone the same app and configure their own domain, owner identity, router, Redis, and certificates. `OWNER_EMAIL` identifies the deployment owner. `OPENVPN_PUBLIC_HOST` is the public VPN hostname inserted in profiles and must match the RouterOS server certificate identity. The portal website hostname follows the operator's DNS/CDN and TLS configuration; direct RouterOS hosting must route that hostname to the MikroTik portal listener. App URLs remain relative.

## Repository and release checkpoint

- Canonical source: https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui
- Application baseline: `c71d15e9dd59e420b9ddb0bcbefff55f1f0e993c` (PR #1099); the acceptance handoff was refreshed in PR #1100.
- Current image version: `v2.9.2`, Linux ARM64 manifest digest `sha256:85c188193d87cda30e13e4f909ebc1211ef614bf23ee3162a35fd32cac3bc972`.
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

## Remaining acceptance work

- Complete a full data-plane client tunnel test from a client with a usable TUN/Wintun interface. The current CLI acceptance validated the profile-based OpenVPN handshake using a null device; it did not route client traffic.
- Review the responsive UI in desktop and mobile browsers.
- Verify public TLS and CDN-to-MikroTik origin health in the operator's deployment environment. The repository does not contain operator-specific DNS, CDN rules, or certificate material.

Do not add private production status, domains, router addresses, credentials, certificate material, or other operator-specific evidence to this handoff.
