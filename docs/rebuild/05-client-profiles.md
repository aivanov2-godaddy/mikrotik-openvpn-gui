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

References: [OpenVPN export command](https://manual.mikrotik.com/docs/cli-reference/interface/ovpn-server/server/export-client-configuration/), [RouterOS REST API file read/export and policy requirements](https://manual.mikrotik.com/docs/developer-guides/rest-api/), and [RouterOS Files](https://manual.mikrotik.com/docs/system-information-and-utilities/files/).

## Acceptance

Import and connect from each target platform. At minimum, one disposable Android or iOS device must connect over a mobile/external network and RouterOS must show the expected active session.

## Current implementation checkpoint

- The SQLite device record is account-ID-bound and tracks lifecycle state plus an operation marker.
- `GET /api/me/devices` returns only the active signed-in client's device ID, name, state, and timestamps. It excludes RouterOS certificate IDs/fingerprints and all profile/private-key material. The client view displays this list in a compact WinBox-style table and refreshes it with connection status.
- Self-scope, active-account gating, and owner/anonymous rejection have local regression coverage. Device issuance, profile download, and certificate revocation are not yet implemented; no live RouterOS behavior is implied by this endpoint.
