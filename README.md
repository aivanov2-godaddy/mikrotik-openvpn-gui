# MikroTik OpenVPN Portal




A small Rust portal for managing OpenVPN users on one MikroTik router. Each operator supplies their own owner email, portal hostname, VPN hostname, RouterOS access, and network settings. The repository and image contain no operator domain or router address.

## Theme screenshots

Each theme is shown on the sign-in page and owner Overview with demonstration data. All captures use the dark appearance. Custom shows an illustrative Example Studio brand, since its colors and name depend on the website an owner chooses.

| Theme | Landing page | Overview |
| --- | --- | --- |
| Orbit | ![Orbit landing page](docs/screenshots/themes/orbit-landing.jpg) | ![Orbit Overview](docs/screenshots/themes/orbit-overview.jpg) |
| Status | ![Status landing page](docs/screenshots/themes/status-landing.jpg) | ![Status Overview](docs/screenshots/themes/status-overview.jpg) |
| 3D OVPN | ![3D OVPN landing page](docs/screenshots/themes/three-d-landing.jpg) | ![3D OVPN Overview](docs/screenshots/themes/three-d-overview.jpg) |
| NEON | ![NEON landing page](docs/screenshots/themes/neon-landing.jpg) | ![NEON Overview](docs/screenshots/themes/neon-overview.jpg) |
| Signal | ![Signal landing page](docs/screenshots/themes/signal-landing.jpg) | ![Signal Overview](docs/screenshots/themes/signal-overview.jpg) |
| Aurora | ![Aurora landing page](docs/screenshots/themes/aurora-landing.jpg) | ![Aurora Overview](docs/screenshots/themes/aurora-overview.jpg) |
| Graphite | ![Graphite landing page](docs/screenshots/themes/graphite-landing.jpg) | ![Graphite Overview](docs/screenshots/themes/graphite-overview.jpg) |
| Cosmos | ![Cosmos landing page](docs/screenshots/themes/cosmos-landing.jpg) | ![Cosmos Overview](docs/screenshots/themes/cosmos-overview.jpg) |
| Las Vegas | ![Las Vegas landing page](docs/screenshots/themes/vegas-landing.jpg) | ![Las Vegas Overview](docs/screenshots/themes/vegas-overview.jpg) |
| Botanical | ![Botanical landing page](docs/screenshots/themes/botanical-landing.jpg) | ![Botanical Overview](docs/screenshots/themes/botanical-overview.jpg) |
| Arctic | ![Arctic landing page](docs/screenshots/themes/arctic-landing.jpg) | ![Arctic Overview](docs/screenshots/themes/arctic-overview.jpg) |
| Ember | ![Ember landing page](docs/screenshots/themes/ember-landing.jpg) | ![Ember Overview](docs/screenshots/themes/ember-overview.jpg) |
| Custom | ![Custom landing page with sample branding](docs/screenshots/themes/custom-landing.jpg) | ![Custom Overview with sample branding](docs/screenshots/themes/custom-overview.jpg) |

[View VPN user management and mobile screenshots →](docs/screenshots/README.md)


## What runs




The project needs two containers on RouterOS: `portal` and private `redis`. The portal stores durable SQLite data on its persistent `/data` volume; Redis stores sessions and login rate limits. There is no separate SQL container, and Redis has no public port mapping. The portal uses RouterOS REST over verified HTTPS.




## Clone and configure




1. Copy [`.env.example`](.env.example) to `.env` and set a unique owner email, one-time setup token, and the VPN hostname that clients will use.
2. Set `ROUTEROS_URL`, `ROUTEROS_USERNAME`, and `ROUTEROS_PASSWORD` for an already-authorized RouterOS identity. Keep HTTPS certificate verification enabled. Set `ROUTEROS_CONNECT_ADDRESS` only when the portal needs a private address to reach that same verified HTTPS hostname.
3. Configure the RouterOS OpenVPN server with one enabled IP-mode listener, a TLS server certificate matching `OPENVPN_PUBLIC_HOST`, TLS 1.2, a supported cipher/auth pair, and `require-client-certificate=no`. The portal currently manages PPP username/password accounts and does not change global certificate revocation policy.
4. Configure a TLS certificate for the operator's portal hostname. For a direct RouterOS deployment, map the operator's host-specific origin route to the MikroTik listener; the app and image contain no production hostname.
5. Keep `.env`, passwords, router certificates, private keys, and deployment settings out of Git and image layers.




The owner creates each VPN user's username, email, and password. The portal stores an Argon2id hash and sets the same password on that user's RouterOS PPP secret over HTTPS. After signing in, the client can download a ready-to-import `.ovpn` file containing their verified VPN username/password and the public CA certificate. Import it into OpenVPN Connect and connect; no client private key is included. **Keep the downloaded file private: anyone holding it has that VPN account's password.** The portal reads only that client's current RouterOS secret for this explicit export and does not add a recoverable password store.




Current OpenVPN Connect on Windows, macOS, Android, and iOS/iPadOS, OpenVPN 3 Linux, and current OpenVPN for Android support the inline credential format. Community clients support it in maintained 2.6.x and 2.7.3+; older versions and third-party importers may require the **Download without saved login** option and manual credential entry. For portable ready-to-import downloads, use 12–127 printable ASCII password characters; spaces and symbols are preserved literally. Existing passwords that cannot be represented safely remain usable with the download without saved login.




Deleting a user disables the PPP secret, disconnects its active OpenVPN sessions, removes the secret, and verifies the RouterOS readback. Revocation applies to that user's whole account, including previously downloaded ready-to-import profiles.




## Run with Docker Compose




Copy `.env.example` to `.env`, fill in the owner, VPN, and RouterOS settings, and use a random setup token of at least 32 characters. Compose passes only named application settings to the portal. For RouterOS password, authenticated Redis URL, and setup token, prefer the `ROUTEROS_PASSWORD_FILE`, `REDIS_URL_FILE`, and `OWNER_SETUP_TOKEN_FILE` options with secret files instead of environment values; set only one source for each. Place the files in the ignored `secrets/` directory (or set `PORTAL_SECRETS_DIR`); it is mounted read-only at `/run/secrets`. For direct HTTPS, set `TLS_CERT_FILE` and `TLS_KEY_FILE` to those in-container paths and keep `LISTEN_ADDR=0.0.0.0:8080`. Then run `docker compose up -d`.




Compose runs Redis on a private project network and publishes the portal locally on `127.0.0.1:18888` for development. Use HTTPS for sign-in because session cookies require it. Remove `OWNER_SETUP_TOKEN` from `.env` (or delete its secret file) after owner setup; an existing owner account does not require the token on restart.




## Logo asset




The OpenVPN logo SVG in `static/openvpn-logo.svg` comes from [Wikimedia Commons](https://commons.wikimedia.org/wiki/File:OpenVPN_logo.svg), where it is marked public domain. The Commons page also notes that OpenVPN is a trademark of OpenVPN Inc.




The App catalog and Compose file pin immutable registry digests for the ARM64 portal image and private Redis image. Update the portal digests in both files to the exact published manifest when preparing a release. Keep DNS/CDN rules, certificate files, and TLS key passwords in the operator's deployment environment.




See [`docs/rebuild/05-deployment.md`](docs/rebuild/05-deployment.md), [`docs/rebuild/05-client-profiles.md`](docs/rebuild/05-client-profiles.md), and [`docs/rebuild/08-image-and-rollout.md`](docs/rebuild/08-image-and-rollout.md). Current implementation and acceptance state are in [`docs/rebuild/09-acceptance-and-current-blockers.md`](docs/rebuild/09-acceptance-and-current-blockers.md).


## Live VPN statistics and activity history

Each portal-managed user has one Edit button. Its dialog contains profile settings, Edit password, Suspend/Activate, Delete, Disconnect sessions, and an optional expiry date. Suspending blocks new connections; select the disconnect option to end current tunnels immediately. Password changes also offer immediate disconnect. Disconnect alone ends current tunnels but does not prevent automatic reconnect. Password edits accept 12–127 printable ASCII characters compatible with saved-login imports. After a password change the client must sign in again with the new password, then download and import a fresh profile; previously downloaded files keep the old password.

Password changes verify RouterOS readback before completing. If a change is interrupted, client sign-in and profile downloads remain blocked for that account until the owner retries Edit password successfully. Other users remain available. Client portal sessions created before this release must sign in again.

Stats shows the VPN session's username, tunnel address, endpoint and uptime when RouterOS exposes them. It does not collect browsing destinations or packet contents. Unavailable data is labeled rather than inferred.


The owner VPN users view lists live OpenVPN sessions, their available RouterOS details, per-user byte totals, and aggregate totals for sessions that are active at the time of each refresh. These sampled tunnel-interface counters follow RouterOS resets; static-interface counters may persist across reconnects. Session and interface reads are successive polling snapshots, so reconnects during a refresh can change attribution until the next sample. These are not lifetime account totals. Missing counters are shown as unavailable, and a failed RouterOS refresh clears the prior session readings. The portal polls every 15 seconds while the owner view is active.


The History view records portal sign-ins and VPN user actions in the persistent SQLite database. Entries include the actor and role, action, target, time, outcome, and limited action metadata. Control characters are removed from recorded fields, and the newest 10,000 events are retained. The history covers actions performed through this portal; it does not include RouterOS activity outside the portal.

### Health, Connections and staff administrators

**Health** provides read-only RouterOS, Redis, database, storage and certificate diagnostics with a timestamp and troubleshooting guidance. **Connections** records observed VPN sessions separately from portal actions, with addresses, uptime and attributable traffic. Collection gaps and uncertain endings are labeled; short sessions between polls can be missed.

The owner can create **Viewer** accounts for operational read access and **Operator** accounts for VPN user management. Owner security, staff administration, VPN server setup and access-policy definitions remain owner-only. No staff account is created automatically. Password, role and availability changes invalidate existing staff sessions on their next API request.

See [permissions, observation limits and upgrade guidance](docs/features/diagnostics-connections-roles.md).

### Management API

Optional [private Telegram management](docs/features/telegram-management.md)
provides a menu for one verified numeric Telegram user, using a scoped API token.

Automate supported VPN operations with scoped, expiring owner-issued bearer tokens.
See the [management API guide](docs/features/management-api.md) and
[OpenAPI 3.1 schema](static/openapi.json) for endpoints, examples and limits.

### Telegram notifications

The owner **Notifications** menu connects a dedicated Telegram bot to a verified
private chat. Choose RouterOS reachability/recovery, low storage, portal TLS
certificate expiry and approaching account-expiry warnings. Preferences start
disabled; persistent cooldowns and bounded retries limit repeated alerts. No
email delivery is used. A stopped/offline hosting router cannot send alerts.
See [Telegram setup and delivery limits](docs/features/telegram-notifications.md)
for the private token mount, BotFather naming and downloadable bot artwork.

### Groups and notes

Open **Groups & notes** to search managed accounts by username, email, group or
private note. The owner manages group names; Owners and Operators save a user's
group and notes inside the existing **Edit** dialog. Viewers can read them.
Notes are never shown to VPN clients or copied into audit events. Each user has
one optional group; grouping alone does not change VPN access. Assign an existing
policy to explicitly selected group members through the normal reviewed bulk
flow, up to 25 accounts per batch. See [groups and notes](docs/features/user-groups.md).

### Account expiry

Set a future expiry in the Edit dialog (shown in your browser’s local time, stored in UTC). Expired users immediately lose portal sign-in and profile access. A background worker checks every 30 seconds, disables the verified portal-managed RouterOS account and disconnects its VPN tunnels. Router outages delay enforcement on the router; the portal retries automatically. Clearing or extending expiry does not activate a disabled account: use Activate explicitly. The portal must be running to enforce expiry on RouterOS.

### Persistent usage

Stats includes 7-, 30-, and 90-day totals plus current-calendar-month (UTC) per-user totals and daily upload/download charts. A background collector samples every 30 seconds even when no owner page is open. Daily totals and counter baselines persist in SQLite, with 180-day retention. Collection begins when this version is installed; older traffic cannot be reconstructed. Account IDs isolate usage when a username is deleted and recreated.

Accounting uses measured OpenVPN interface deltas. First samples, reconnects, router/counter resets, ambiguous or unavailable bindings and polling gaps are excluded. Multi-session users are excluded when RouterOS counters cannot be uniquely attributed. Short connections entirely between samples may be missed. Daily buckets use UTC and assign an interval to the day it ends. These are observed totals, not billing-grade accounting. Existing live tunnel counters remain a separate view.

### History filters and export

Filter History by action, outcome, exact actor/target user, and inclusive UTC dates. Export CSV downloads the matching retained events (up to 10,000), independently of pagination. CSV cells are quoted and spreadsheet formulas neutralized. Exports are owner-only and private/no-store. History records portal actions, including expiry and session disconnection; it does not record websites, packet contents, or router activity performed outside the portal.


### Bulk user management

VPN Users supports batches of up to 25 managed accounts: Suspend, Activate,
assign an existing profile/policy, or set/clear expiry. Select accounts, preview,
then explicitly apply. Clearing expiry does not activate a suspended account.
Suspension offers a separate disconnect option. Each change uses the same
verified single-user operation and audit entry; batches are not atomic. The
results distinguish verified changes, unverified outcomes and unattempted rows.
An immutable account ID prevents a reviewed operation targeting a replacement
account recreated with the same username.

CSV import accepts UTF-8 `username,email,password` columns in any order, with
standard quoted fields. Use 1–25 rows, a file smaller than 64 KB, and unique
12–127 character printable ASCII passwords compatible with ready-import profiles.
The request limit may require smaller batches for long values. Preview detects
invalid, duplicate, reserved and existing identities without creating accounts.
Passwords remain in browser/request memory, are omitted from previews and logs,
and are not stored as a bulk plan. Close/reload the page to discard the selected
file; protect the source CSV yourself. There is no bulk credential export or
mass-delete operation.


### Device onboarding and profile freshness

Clients get device-specific steps for Windows, macOS, Android, iPhone/iPad and
Linux, with automatic detection and a manual device selector. The existing
ready-import button stays available. Linux and third-party clients can use
**Download without saved login** when their importer does not support saved
credentials. See the [official file-import guide](https://openvpn.net/connect-docs/import-profile/)
and [Linux client guide](https://openvpn.net/as-docs/tutorials/tutorial--connect-with-linux/).

The portal compares an opaque current revision with the last profile prepared on
that browser for the same account. Password changes, profile assignments and supported public server
setting changes show **Download it again** after sign-in or the next check.
Only account identifiers and opaque revisions are remembered locally; no password,
profile contents, credential stamp or password hash is stored in this marker.
A prepared download does not prove that the VPN app imported it. Markers do not
synchronize across devices and can be cleared with browser data. Certificate
replacement retaining the same RouterOS certificate name is not separately
tracked by this notification; profile downloads always retrieve the current CA.

## Owner security

Open **Security** in the owner sidebar to manage passkeys, recovery codes and
portal browser sessions. Password sign-in remains available. Sensitive changes
require authentication within the previous five minutes; use Confirm password
when prompted. Recovery codes are shown once and only their hashes are stored.
Each code can sign in as the owner once; generating a new set invalidates the old
set. Keep the downloaded codes private.

Passkeys are opt-in. Set both `OWNER_WEBAUTHN_ORIGIN` (for example,
`https://portal.example.com`) and `OWNER_WEBAUTHN_RP_ID` (`portal.example.com`). The
RP domain must exactly match the public HTTPS portal hostname. No domain is inferred
from request headers. Leave both empty to disable passkey registration/login.
The real owner must approve enrollment using their own device unlock or security
key. Removing a passkey also revokes portal sessions created with that passkey.
Revoking a browser session does not disconnect VPN tunnels or affect clients.

After this migration, previously issued owner sessions require a fresh sign-in so
they can enter the durable revocation index. Existing client sessions are unchanged.
WebAuthn challenges are single-use, session-bound and valid for two minutes. Browser
sessions are checked against the SQLite revocation index on every authenticated
owner API request; a failed index lookup denies access. Static pages remain available
for signing in again.
