# Task 05 — Client OpenVPN profiles

## Profile model

- Each active client downloads their own `.ovpn` attachment after signing in. The profile uses `OPENVPN_PUBLIC_HOST` and the read-back RouterOS listener port/protocol.
- Profiles use PPP username/password authentication, the validated public CA certificate, and server verification directives. The default **Download profile** action sends an authenticated, CSRF-protected POST to `/api/me/profile` and includes that client's credentials in exactly one inline `<auth-user-pass>` block. OpenVPN Connect recognizes it as an auto-login profile; a separate Save Password checkbox is not needed. No client certificate or private key is included.
- A ready-to-import file contains the readable VPN password. The client view explains that anyone holding it can use that VPN account. The separate **Download without saved login** link uses the existing GET endpoint and includes no password.
- Credential export resolves the active client account, reads only its validated RouterOS secret ID over verified TLS, rechecks its exact identity/ownership/service/enabled state, and compares the password with the local Argon2id hash. Missing credentials or a router-only password rotation fail closed. No new recoverable password store is created.
- Profile download requires one unambiguous enabled RouterOS server in IP mode, `require-client-certificate=no`, a supported TLS 1.2 setting, and a supported cipher/authentication pair. The server certificate identity must match the configured VPN hostname.
- Responses are `Cache-Control: no-store, private`; downloads are limited to the active client account. Invalid CA data or incompatible RouterOS settings fail closed.
- RouterOS usernames are limited to 27 characters. Passwords are restricted by the portal's validation and RouterOS limits.
- Account deletion disables the PPP secret, disconnects active OVPN sessions, and verifies the record is gone. It revokes that account across devices; it is not per-device certificate revocation.

## Compatibility

- RouterOS 7.25 says the simplest OpenVPN setup needs only a server certificate, creates VPN users as PPP username/password accounts, and requires the cipher to be specified because cipher autonegotiation is unsupported.
- The generated profile pins `cipher` and `data-ciphers` to the verified RouterOS cipher and includes the authentication setting accepted by the server.
- The profile includes `setenv CLIENT_CERT 0` for OpenVPN Connect's password-only mode, validates the server certificate with the public CA, and rejects a server configured to require a client certificate.
- Inline credentials are supported by current OpenVPN Connect on Windows, macOS, Android, and iOS/iPadOS; OpenVPN 3 Linux; current OpenVPN for Android; and maintained Community 2.6.x / 2.7.3+. Community 2.7.3 fixed a management-interface regression that could prompt despite inline credentials. Older clients and third-party importers should use the passwordless GET download if their importer does not support the inline block.
- Ready-to-import passwords must contain 12–127 printable ASCII bytes. Spaces, quotes, backslashes, `#`, and `;` are preserved as raw credential text. Control characters, non-ASCII text, oversized values, and the inline closing marker are rejected rather than changed; the existing passwordless download remains available for those accounts.
- The portal does not enable global CRL checks or change unrelated certificate services. The optional certificate-per-device lifecycle code is disabled and is not required for this profile path.

References: [RouterOS 7.25 OpenVPN](https://manual.mikrotik.com/docs/7.25/virtual-private-networks/openvpn/), [RouterOS OVPN server properties](https://manual.mikrotik.com/docs/7.25/cli-reference/interface/ovpn-server/server/), [OpenVPN Connect FAQ](https://openvpn.net/connect-docs/troubleshooting-faqs/), and [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/).

Inline-import references: [OpenVPN 3 parser](https://github.com/OpenVPN/openvpn3/blob/master/openvpn/client/cliopthelper.hpp), [OpenVPN for Android importer](https://github.com/schwabe/ics-openvpn/blob/master/main/src/main/java/de/blinkt/openvpn/core/ConfigParser.java), and [Community 2.7.3 release notes](https://github.com/OpenVPN/openvpn/releases/tag/v2.7.3). Shared-core/source compatibility is not a claim that every OS/device has been physically tested.

## Acceptance

Download the ready-to-import profile after client portal sign-in, import it in OpenVPN Connect on desktop and mobile, and verify connection without entering credentials again. Connect from an external network and verify the corresponding RouterOS OVPN active session. Separately check the download without saved login and its manual credential prompt. Delete the client and confirm the session disconnects and a new connection is rejected, including when using the saved-login profile.
