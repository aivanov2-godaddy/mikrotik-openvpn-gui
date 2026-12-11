# Task 03 — RouterOS OpenVPN backend

## Safety requirements

- Use an already-authorized RouterOS identity over HTTPS with normal certificate validation. Never create a RouterOS account or log credentials.
- Read routes, interface addresses, pools, PPP profiles, certificates, OVPN servers, and the relevant firewall path before proposing router changes.
- Limit writes to clearly named project-owned objects. Stop on name or subnet conflicts and verify every change by RouterOS readback.
- Do not change global certificate revocation settings, Cloudflare, or reverse-proxy services as part of OpenVPN setup.

## Implemented portal behavior

- Owner-only `GET /api/routeros/inventory` returns a limited view of router resources, OVPN server settings, active OVPN sessions, PPP users, and certificate revocation flags. It excludes PPP passwords, raw RouterOS replies, private keys, and caller addresses.
- The REST adapter uses HTTPS, rejects embedded URL credentials and extra URL paths, disables redirects, enforces request timeouts and response-size limits, verifies the RouterOS certificate, and can use a mounted CA root.
- Owner-only user creation creates an OVPN-only PPP secret, reads back its exact name, service, marker, and `.id`, then activates the local account. Local login stores only an Argon2id hash.
- User deletion is restricted to the exact portal-marked OVPN secret. It disables and verifies the secret, disconnects and verifies active OVPN sessions, rechecks ownership, deletes the secret, and verifies its absence before removing the local account. Uncertain changes remain in `revoking` for retry.
- Client status is scoped to the signed-in client. Incomplete active-session records fail closed rather than being reported as disconnected.
- Client profile download requires one unambiguous enabled server that is compatible with the configured host and profile builder. The builder validates the server settings and the public CA certificate, then emits a password-authenticated profile with no client certificate, private key, or embedded password.
- RouterOS's certificate `ca` field names the issuing certificate; it is not a CA yes/no flag. The profile builder follows that name where available, verifies every certificate fingerprint and signature, validates CA constraints, and falls back to X.509 issuer matching for externally issued certificates.

## Router OpenVPN prerequisites

RouterOS must have one enabled IP-mode OVPN listener, a server certificate whose SAN matches the deployment's `OPENVPN_PUBLIC_HOST`, a PPP profile and client address pool, TLS 1.2, and a supported cipher/authentication pair. For the password-only profile path, set `require-client-certificate=no`. Usernames must fit RouterOS's 27-character limit.

The optional owner-reviewed setup flow can create the portal-named IP pool, PPP profile, and OVPN server when `OPENVPN_SETUP_ENABLED=true`. Each operator must provide the existing server certificate name, a non-overlapping tunnel subnet, local address and client pool, a listener port/protocol already reachable from the internet, and only the LAN routes clients should receive. The owner sees the exact actions, conflicts, and safety notes before applying. Apply is explicit, refuses subnet/name conflicts and active sessions, changes only the named portal-owned objects, and verifies RouterOS readback. A certificate hostname and trust-chain check must succeed before apply. The flow never changes firewall rules, NAT, IP routes, certificates, or RouterOS accounts; operators must review and establish reachability separately. Test an actual client connection after setup.

For clones, keep the deployment hostname in `OPENVPN_PUBLIC_HOST` and provide that operator's own existing certificate and network choices through environment variables. Do not commit a hostname, router address, certificate, or secret to the repository.

## References

- [RouterOS 7.25 OpenVPN guide](https://manual.mikrotik.com/docs/7.25/virtual-private-networks/openvpn/)
- [RouterOS 7.25 OVPN server properties](https://manual.mikrotik.com/docs/7.25/cli-reference/interface/ovpn-server/server/)
- [RouterOS 7.25 PPP AAA](https://manual.mikrotik.com/docs/7.25/authentication-authorization-accounting/ppp-aaa/)
- [RouterOS 7.25 REST API](https://manual.mikrotik.com/docs/7.25/developer-guides/rest-api/)
