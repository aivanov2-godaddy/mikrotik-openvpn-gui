# Task 05 — Client OpenVPN profiles

## Profile model

- Each active client downloads their own `.ovpn` attachment after signing in. The profile uses `OPENVPN_PUBLIC_HOST` and the read-back RouterOS listener port/protocol.
- Profiles use PPP username/password authentication. They include the validated public CA certificate and server verification directives, and contain no user password, client certificate, or private key. OpenVPN Connect prompts for credentials at connection time.
- Profile download requires one unambiguous enabled RouterOS server in IP mode, `require-client-certificate=no`, a supported TLS 1.2 setting, and a supported cipher/authentication pair. The server certificate identity must match the configured VPN hostname.
- Responses are `Cache-Control: no-store, private`; downloads are limited to the active client account. Invalid CA data or incompatible RouterOS settings fail closed.
- RouterOS usernames are limited to 27 characters. Passwords are restricted by the portal's validation and RouterOS limits.
- Account deletion disables the PPP secret, disconnects active OVPN sessions, and verifies the record is gone. It revokes that account across devices; it is not per-device certificate revocation.

## Compatibility

- RouterOS 7.25 says the simplest OpenVPN setup needs only a server certificate, creates VPN users as PPP username/password accounts, and requires the cipher to be specified because cipher autonegotiation is unsupported.
- The generated profile pins `cipher` and `data-ciphers` to the verified RouterOS cipher and includes the authentication setting accepted by the server.
- The profile includes `setenv CLIENT_CERT 0` for OpenVPN Connect's password-only mode, validates the server certificate with the public CA, and rejects a server configured to require a client certificate.
- The portal does not enable global CRL checks or change unrelated certificate services. The optional certificate-per-device lifecycle code is disabled and is not required for this profile path.

References: [RouterOS 7.25 OpenVPN](https://manual.mikrotik.com/docs/7.25/virtual-private-networks/openvpn/), [RouterOS OVPN server properties](https://manual.mikrotik.com/docs/7.25/cli-reference/interface/ovpn-server/server/), [OpenVPN Connect FAQ](https://openvpn.net/connect-docs/troubleshooting-faqs/), and [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/).

## Acceptance

Import the profile in OpenVPN Connect on desktop and mobile, sign in with the created client's credentials, connect from an external network, and verify the corresponding RouterOS OVPN active session. Delete the client and confirm the session disconnects and a new connection is rejected.
