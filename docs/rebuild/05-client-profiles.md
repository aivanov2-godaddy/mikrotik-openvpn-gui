# Task 05 — Client OpenVPN profiles

## Requirements

- Create one certificate per client/device and generate a self-contained `.ovpn` profile compatible with OpenVPN Connect on Windows, macOS, Android, and iOS/iPadOS.
- Deliver a profile with no separate key passphrase. Validate that the key is unencrypted and matches the certificate before returning it.
- Client downloads are authorized to that client only; owner may issue/revoke profiles.
- Set safe cache headers and never persist or log profile bytes/private keys. Temporary RouterOS export files are removed by exact ID and verified absent.
- Provide concise platform-specific import instructions and a simple retry that cannot duplicate RouterOS user creation.

## RouterOS export constraints verified from MikroTik documentation

- RouterOS documents `/interface/ovpn-server/server/export-client-configuration` with a server, public `server-address`, CA certificate file, client certificate file, and client certificate key file. The OpenVPN guide describes preparing an importable `.ovpn` profile.
- MikroTik's OpenVPN guide says `require-client-certificate` must be enabled for `export-client-configuration` to work. Any server-side change must therefore be part of the reviewed backend plan and verified by readback; it is not assumed by the portal.
- RouterOS documents `/file/read` as the mechanism for retrieving file content (up to 32,768 bytes per request) and `/file` delete for cleanup. Its REST guide says file reads need `ftp,test` and writing an export file needs `ftp`; file deletion also changes router file state.
- Treat the exported profile as a private-key secret. Read it only into bounded, zeroized in-memory buffers; validate the file belongs to the export operation; return `Cache-Control: no-store`; and attempt exact-file cleanup on every path, then verify absence before reporting success.
- The public documentation does not establish this RB5009's generated filename, command response behavior, or the minimum permission set for the profile export command. Verify those details against RouterOS 7.25.3 and the exact existing authorized identity before enabling the flow. Do not broaden an identity or create a RouterOS account to make the flow work.

## Certificate key export constraint

- MikroTik's current certificate guide says `export-certificate` without `export-passphrase` writes only the public `.crt`; with a passphrase it writes an encrypted private-key `.key` (or encrypted PKCS#12), and the command requires the `sensitive` policy. The OVPN configuration exporter separately accepts a `client-cert-key` file, but the public references do not establish how to create that input as an unencrypted key on RouterOS 7.25.3.
- Do not assume an empty export passphrase is supported or that the OVPN exporter removes an existing key passphrase. Before issuing profiles, verify the complete command/file flow on the target version, validate that the returned private key is unencrypted and matches the client certificate, and prove exact temporary-file cleanup. If that cannot be established with the existing authorized identity, keep profile issuance disabled.
- References: [RouterOS certificates](https://manual.mikrotik.com/docs/authentication-authorization-accounting/certificates/) and [OVPN export-client-configuration](https://manual.mikrotik.com/docs/cli-reference/interface/ovpn-server/server/export-client-configuration/).

References: [OpenVPN export command](https://manual.mikrotik.com/docs/cli-reference/interface/ovpn-server/server/export-client-configuration/), [RouterOS REST API file read/export and policy requirements](https://manual.mikrotik.com/docs/developer-guides/rest-api/), and [RouterOS Files](https://manual.mikrotik.com/docs/system-information-and-utilities/files/).

## Acceptance

Import and connect from each target platform. At minimum, one disposable Android or iOS device must connect over a mobile/external network and RouterOS must show the expected active session.

## Current implementation checkpoint

- The SQLite device record is account-ID-bound and tracks lifecycle state plus an operation marker.
- `GET /api/me/devices` returns only the active signed-in client's device ID, name, state, and timestamps. It excludes RouterOS certificate IDs/fingerprints and all profile/private-key material. The client view displays this list in a compact WinBox-style table and refreshes it with connection status.
- Self-scope, active-account gating, and owner/anonymous rejection have local regression coverage. Device issuance, profile download, and certificate revocation are not yet implemented; no live RouterOS behavior is implied by this endpoint.
- `src/profile.rs` implements a bounded (256 KiB) fail-closed validator for a self-contained `.ovpn` buffer. It requires exactly one `<ca>`, `<cert>`, and `<key>` block, validates the PEM certificate data, rejects encrypted PKCS#8 and legacy encrypted-key markers, parses supported private keys with rustls/AWS-LC, and requires an exact certificate/key public-key match. Input/profile storage is zeroizing, and the decoded private-key DER is zeroized after key parsing. Synthetic test-only key/certificate fixtures cover the valid, mismatched, encrypted, malformed, duplicate/missing, and oversized cases.
- The validator is not connected to a profile export or HTTP download endpoint. RouterOS 7.25.3 export filename/response/key workflow and exact temporary-file cleanup remain unverified; profile issuance stays unavailable until those gates and device certificate lifecycle work are implemented.
