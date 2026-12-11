# Task 03 — RouterOS OpenVPN backend

## Requirements

- Discover RouterOS version, routes and address ranges, certificates, PPP profiles, pools, existing OVPN server, and only the firewall facts needed for the plan.
- Choose a VPN address pool only after checking for overlap. Preserve existing route, NAT, firewall, interface, and site-to-site configuration.
- Generate an explicit plan; apply only named app-owned CA/server certificate, pool, PPP profile, OVPN listener, and narrowly scoped rules that are required and absent.
- Make apply idempotent and verify every created/changed field by RouterOS readback. On conflict, stop and explain the exact issue.
- Use verified TLS and an already-authorized write identity. Do not create RouterOS accounts. Do not save credentials in image layers, Git, logs, or diagnostics.
- RouterOS must bootstrap the container, VETH, mounts, and host network before the app can run. The app can then configure the OVPN backend itself.

## Implemented read-only slice

- Owner-only GET /api/routeros/inventory reads /rest/system/resource, /rest/interface/ovpn-server/server, /rest/ppp/active, and /rest/ppp/secret.
- The adapter requires HTTPS, rejects embedded URL credentials and extra URL paths, disables redirects, enforces request timeouts and a response-size cap, verifies certificates, and optionally adds a mounted PEM CA through ROUTEROS_CA_CERT.
- The PPP secret request uses RouterOS .proplist for name/service/profile/disabled/comment; it does not request the password field. The API returns an allowlisted device/server/OpenVPN-user/session projection and does not expose private keys, caller IPs, raw RouterOS responses, or RouterOS errors.
- The UI polls this endpoint every 15 seconds while the owner session is active. Failed verification is shown as unavailable; it does not report guessed state.
- Adding a portal-managed client first rereads all OVPN server rows and proceeds only when RouterOS reports exactly one enabled server, a nonblank server name, and `require-client-certificate=true`. Unknown server flags, multiple enabled listeners, disabled-only, and password-only configurations fail before local account reservation or PPP secret writes. This is a readiness guard; it does not configure the server.
- RouterOS documents REST as HTTPS Basic Auth over the REST wrapper and warns against HTTP; .proplist narrows returned fields; OpenVPN server settings are under /interface/ovpn-server/server, and PPP credentials are held under /ppp secret. See [MikroTik REST API](https://manual.mikrotik.com/docs/developer-guides/rest-api/), [OpenVPN](https://help.mikrotik.com/docs/spaces/ROS/pages/2031655/OpenVPN), and [PPP AAA](https://help.mikrotik.com/docs/spaces/ROS/pages/132350049/PPP%2BAAA).

## Live verification blocker

The current VM has no ROUTEROS_URL, ROUTEROS_USERNAME, ROUTEROS_PASSWORD, or CA certificate configured. The endpoint is not live-verified against the RB5009. The available inventory identity was previously narrowed to read-only. A read-only WinBox check on RouterOS 7.25.3 returned zero OVPN server rows. Live configuration and user lifecycle wait for an existing authorized write identity and a verified server setup. No RouterOS write has been attempted.
