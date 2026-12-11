# Task 04 — Add, list, and delete VPN users

## Add

- Validate username, email, password, ownership, duplicate state, and the current RouterOS server before mutation.
- Reserve a pending local account, create an OVPN-only PPP secret, and verify exact RouterOS name, service, operation marker, and `.id` before activating the account.
- Store an Argon2id password hash locally. The requested password is sent only to RouterOS over verified HTTPS to configure PPP authentication; it is not returned to the browser or written to application logs.
- If a create response or database activation is uncertain, identify the exact portal-marked secret, disable it, disconnect matching sessions, verify each step, and only then remove it. Preserve an explicit partial state if readback is inconclusive.

## List and status

- RouterOS is the source of truth for PPP user enablement and active sessions. SQLite supplies only local login/email metadata and the account-to-RouterOS identity mapping.
- Owner inventory is allowlisted. Client status returns only the authenticated client's own OpenVPN session and uptime.

## Delete

- Confirm the exact username in the owner UI.
- Change the local account to `revoking` first. Confirm the RouterOS record still has the expected `.id`, exact username, `service=ovpn`, and portal marker.
- Disable the secret and read back all ownership fields plus the disabled state. Disconnect active OVPN PPP sessions by exact session ID and verify none remain.
- Recheck ownership and disabled state immediately before deletion. Delete only the exact managed record, verify the record and sessions are absent, then remove the local account. If any readback fails, leave the account in `revoking` for a safe retry.
- Deleting a user revokes the whole PPP account. Each profile prompts for the same username/password used for portal login; the profile itself contains no password.

## Verification

The Rust tests use a local mock RouterOS REST server for successful add/delete, create-response loss, disabled secret handling, immediate session disconnect, ownership changes during deletion, and fail-closed handling of incomplete active-session records. These tests do not replace RouterOS readback or a real OpenVPN client acceptance test.

RouterOS REST maps GET/PUT/PATCH/DELETE to the corresponding read/add/change/remove operations. See [PPP secret](https://manual.mikrotik.com/docs/7.25/cli-reference/ppp/secret/), [PPP active sessions](https://manual.mikrotik.com/docs/7.25/cli-reference/ppp/active/), and [REST API](https://manual.mikrotik.com/docs/7.25/developer-guides/rest-api/).
