# Health, connection history and administrator roles

This batch covers #1166, #1167 and #1168. It adds operational visibility and
delegated portal access without installing RouterOS scripts or changing the VPN
server, firewall or management-service settings.

## Permissions

| Capability | Owner | Operator | Viewer | VPN client |
| --- | --- | --- | --- | --- |
| Overview, VPN users and live Stats | Yes | Yes | Yes | No |
| Portal History, Connections and Health | Yes | Yes | Yes | No |
| Read available access policies | Yes | Yes | Yes | No |
| Create, edit and delete VPN users | Yes | Yes | No | No |
| Change VPN passwords, activate/suspend, disconnect and set expiry | Yes | Yes | No | No |
| Preview and run VPN user bulk actions | Yes | Yes | No | No |
| Define/delete access policies and configure the VPN server | Yes | No | No | No |
| Owner passkeys, recovery codes and owner session management | Yes | No | No | No |
| Create or change staff administrator accounts | Yes | No | No | No |
| Download own VPN profile and see own connection status | No | No | No | Yes |

Staff accounts are separate from VPN users. Creating an administrator does not
create a VPN credential or grant router-terminal access. No staff account or
shared default password is installed automatically. The owner selects the least
privilege role required by each person.

Permissions are enforced by the API. Password, role and availability changes to
a staff account invalidate existing staff sessions at their next API request.
Previously downloaded VPN profiles are unrelated to administrator sessions.

## Health & Diagnostics

Health checks report component status and a check timestamp. An unavailable
component does not hide the remaining results. Messages describe a next step
without exposing private configuration, credentials or upstream error bodies.
Checks are read-only and bounded; refreshing Health does not repair or reconfigure
the router.

Certificate validity is different from public browser trust. A configured leaf
certificate's dates alone do not prove that its hostname, chain, revocation
status and public trust are correct. RouterOS connectivity uses the portal's
existing verified HTTPS client. See the individual diagnostic description for
the scope of each result.

## Connections versus History

**History** records portal actions: who signed in or changed a VPN account and
whether the action succeeded. It is not a router-wide audit of everything each
VPN client did.

**Connections** records observed VPN sessions from the existing periodic
RouterOS snapshot. It shows available session addresses, observation times,
uptime and attributable traffic. An observation is not an exact router event.
A short session entirely between polls can be missed; the end is first observed
on a subsequent successful poll. Restarts, failed polls, identity ambiguity and
counter discontinuities break continuity. Unknown intervals must remain marked
unknown rather than being converted into exact connect/disconnect events or
estimated traffic.

Traffic reflects conservative observed tunnel counter deltas. It does not show
visited websites, decrypted application traffic or a complete destination log,
and it is not billing-grade accounting. A replacement account must not inherit
the previous account's records merely because its username is reused.

## Upgrade and rollback

Migrations 0014 and 0015 add staff authorization and observed connection data.
Preserve the accepted image and a stopped, consistent copy of its database before
upgrading. Migrate a separate data volume, verify the migration checksums and
existing identities, then switch the production container to that volume. Keep
the old image paired with its unchanged database for rollback; do not start an
older binary against the newer schema.

Do not drop or edit existing migrations, bypass image scans or consume the
deployment storage reserve to force an upgrade. Installation settings remain
operator supplied; no specific production hostname belongs in shared defaults.
