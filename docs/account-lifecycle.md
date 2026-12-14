# Account access controls

Each portal-managed user has one **Edit** dialog. A standalone disconnect removes
that user's active OpenVPN sessions and verifies they disappeared; it leaves the
account’s enabled state unchanged. Enabled, unexpired clients may reconnect. Other PPP services and other users are
not disconnected.

Suspension blocks new connections. The optional **Disconnect active sessions**
control also removes existing tunnels. Password changes update both RouterOS and
the portal's download credentials; a newly downloaded profile contains the new
password. Existing profiles keep the old password. The same optional disconnect
control can end existing tunnels after the password is saved. If the password was
saved but disconnect verification fails, the portal reports that distinction.

Expiry times are stored persistently as UTC Unix seconds. New expiry dates must
be in the future; clearing or extending a date never reactivates a disabled user.
Use **Activate** separately after updating an expired date.

The portal checks expiry on startup and every 30 seconds. At the deadline, portal
sign-in and profile access are denied; the worker disables the verified managed
RouterOS account and removes its active OpenVPN sessions. RouterOS enforcement
requires the portal to be running and able to reach the router. Missed deadlines
are retried on recovery. This is not a RouterOS-native offline scheduler.

Owner API routes require a current owner session and CSRF header:

| Route | Request |
|---|---|
| `POST /api/vpn-users/{username}/disconnect` | No body |
| `PATCH /api/vpn-users/{username}/expiry` | `{"expires_at": 1893456000}` or `{"expires_at": null}` |
| `PATCH /api/vpn-users/{username}/state` | `{"enabled": false, "disconnect_sessions": true}` |
| `PUT /api/vpn-users/{username}/password` | `password`, `password_confirmation`, optional `disconnect_sessions` |

`disconnect_sessions` defaults to `false`. Automatic expiry always disconnects.
All controls are restricted to accounts whose RouterOS ID, username, OpenVPN
service and portal ownership marker match the persistent account record.
