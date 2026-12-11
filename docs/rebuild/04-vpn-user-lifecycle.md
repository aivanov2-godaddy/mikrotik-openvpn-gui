# Task 04 — Add, list, and delete VPN users

## Add

- Validate username/email/password and check duplicate state before mutation.
- Create the RouterOS PPP secret, read back the exact account and profile, then store the website login hash and issue its client certificate/profile.
- Report success only after every required RouterOS object is verified and the profile is ready. Compensate only exact objects created by the operation; report unresolved partial state clearly.

## List

- RouterOS is the source of truth for VPN account enablement and active sessions. Join only non-secret local metadata needed for email/login.
- Live changes arrive without manual refresh.

## Delete

- Confirm the exact username in a clear destructive-action dialog.
- Revoke and verify the profile certificates owned by that account before deleting the RouterOS account. Read back absence, revoke its website sessions, and verify unrelated users are unchanged.

## Implemented local slice

- Owner-only `POST /api/vpn-users` and `DELETE /api/vpn-users/{username}` routes require CSRF validation. Creation accepts narrowly validated usernames/emails and a confirmed client password; it stores only an Argon2id hash locally.
- The database reserves a client as `pending` before RouterOS mutation and uses a distinct account UUID for sessions. Login only accepts `active` accounts. A failed create response is read back by its unique operation marker and compensated only if the exact marked PPP secret can be identified and removed.
- RouterOS creation explicitly sets PPP `service=ovpn`; it never accepts the RouterOS default `service=any`. Activation follows fresh readback of exact username, service, marker, and `.id`.
- Deletion is limited to the exact `.id` associated with the local account and a matching portal marker. The database first changes to `revoking`; deletion is reported only after readback confirms absence. Retrying a stale `revoking` operation can finish cleanup, and a deleted account's session UUID does not become valid if the username is later reused.
- Account deletion fails before any RouterOS read/write while any owned device is pending, active, or revoking. Only devices already verified as revoked permit PPP secret deletion; their metadata is then removed with the owning account.
- Owner device issue/revoke routes now drive the device lifecycle through an injectable backend. The owner UI shows add/revoke controls only when the corresponding verified capability is available. Production has no issuer/revoker configured yet, so the controls remain unavailable and requests fail closed before mutation.
- The owner UI now has a compact Add user form and exact-name delete confirmation. Inventory shows Delete only when local account UUID, username, RouterOS `.id`, and marker all match. Passwords and RouterOS `.id` values are not returned to the browser.
- This slice is tested against a local mock REST server only. It has not been run against the RB5009.

RouterOS REST maps GET/PUT/DELETE to read/add/remove, and PPP secret `service` defaults to `any`; the portal explicitly sets `ovpn` and verifies the resulting record. See [PPP secret command reference](https://manual.mikrotik.com/docs/cli-reference/ppp/secret/), [PPP AAA](https://manual.mikrotik.com/docs/authentication-authorization-accounting/ppp-aaa/), and [REST API](https://manual.mikrotik.com/docs/developer-guides/rest-api/). Existing identity permission scope and RouterOS 7.25.3 behavior remain to be verified before live use.
