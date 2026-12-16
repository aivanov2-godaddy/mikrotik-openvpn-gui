# Management API

Use the versioned `/api/v1` API to automate the portal's supported operational
features. Requests use an owner-issued bearer token, over your portal's HTTPS
origin. The browser sign-in API remains separate.

The machine-readable [OpenAPI 3.1 document](../../static/openapi.json) describes
the supported methods, payloads, permissions and responses. A running portal
serves the same public schema at `/openapi.json`; it contains no operator
hostname, router address, credentials or runtime configuration.

## Credentials and permissions

Create a separate token for each integration, choose only its required scopes,
and choose an expiry or **No Expire**. Creation returns the secret once; the durable database stores
its hash. Save that secret privately before leaving the creation result. Listing
tokens does not reveal it again. Expired and revoked credentials cannot start
new authorized operations. Tokens cannot create or manage other API tokens.

Token listing uses the existing owner browser session. Creating or revoking a
token additionally requires recent owner authentication and the session's
`x-csrf-token`. An automation token is not an owner browser session and cannot
replace these requirements.

Pass automation credentials in the HTTP header:

```http
Authorization: Bearer <secret returned at creation>
```

Do not put the secret in a URL, source file, profile download, issue or log. Keep
it in your integration's private secret store. The versioned API does not fall
back to a browser cookie when a bearer credential is missing or invalid.

## Scope and endpoint reference

Every path in this table starts with `/api/v1`. Scopes are independent: write
permissions do not imply read permissions. Select a nonempty list of exact
scope names; wildcards, duplicates and unknown scopes are rejected.

| Scope | Methods and paths |
| --- | --- |
| Any valid token | `GET /info` |
| `users:read` | `GET /routeros/inventory`, `GET /vpn-users` |
| `users:write` | `POST /vpn-users`, `POST /vpn-users/bulk/preview`, `PATCH /vpn-users/{username}`, `DELETE /vpn-users/{username}`, `POST /vpn-users/{username}/disconnect`, `PATCH /vpn-users/{username}/state`, `PATCH /vpn-users/{username}/expiry` |
| `users:password` | `PUT /vpn-users/{username}/password` |
| `devices:read` | `GET /vpn-users/{username}/devices` |
| `devices:write` | `POST /vpn-users/{username}/devices`, `DELETE /vpn-users/{username}/devices/{device_id}` |
| `policies:read` | `GET /access-policies` |
| `policies:write` | `POST /access-policies`, `PUT /access-policies/{id}`, `DELETE /access-policies/{id}` |
| `groups:read` | `GET /user-groups`, `GET /vpn-user-metadata`, `GET /vpn-user-metadata/{username}` |
| `groups:write` | `POST /user-groups`, `PUT /user-groups/{id}`, `DELETE /user-groups/{id}`, `PUT /vpn-user-metadata/{username}` |
| `stats:read` | `GET /usage`, `GET /connection-history` |
| `history:read` | `GET /audit-history` |
| `history:export` | `GET /audit-history/export.csv` |
| `health:read` | `GET /health-diagnostics` |
| `router:setup:read` | `GET /routeros/openvpn/setup`, `POST /routeros/openvpn/setup` (read-only preview) |
| `router:setup:write` | `POST /routeros/openvpn/setup/apply` |
| `telegram:read` | `GET /notifications/telegram` |
| `telegram:write` | `PUT /notifications/telegram` (rules for the saved recipient) |
| `telegram:test` | `POST /notifications/telegram/test` (sends a real test message) |

Credential-bearing profile downloads, client `/me` routes, owner security,
passkeys, sessions, recovery, staff administration, initial owner setup, API-token
administration and Telegram pairing/check are outside the bearer API. Complete
Telegram pairing in the owner browser first. The API never returns a VPN
password, bot token or ready-to-import credential profile.

Paths and methods are exact: trailing slashes, percent-encoded paths, `HEAD` and
`OPTIONS` are not alternate supported operations. Query values may be normally
URL-encoded. Usernames are 1–27 ASCII letters, digits, `_`, `-` or `.`; email
addresses are separate fields.

### Token administration and limits

The owner browser uses these separate routes:

| Method | Path | Result |
| --- | --- | --- |
| `GET` | `/api/owner/api-tokens` | Token metadata, scope catalog and limits; no secrets. |
| `POST` | `/api/owner/api-tokens` | Body `{"name":"integration","scopes":["health:read"],"expires_in_days":30}`; `201` returns `{token, entry}` once. |
| `DELETE` | `/api/owner/api-tokens/{id}` | `204` revokes an existing token; repeating for the same retained ID is harmless. |

A token name is trimmed, contains 1–64 Unicode characters and no control
characters. `expires_in_days` is required: use an integer from 1 to 365 for timed
expiry, or `0` for **No Expire**. The browser defaults to 30 days. Non-expiring
tokens remain valid until revoked and count toward the same active-token limit.
Their `expires_at` is `null` in creation, list and `/api/v1/info` responses.
There are at most 20 active tokens and 100 retained token records; old expired/revoked records can be pruned
when another token is created. A public prefix identifies a credential in the
list without exposing its secret. API actions are attributed to the immutable
`api:<token ID>` actor in History.

Each valid token is limited to 300 requests per minute. All versioned requests
share an additional 600-per-minute admission limit and four in-flight slots.
`429` responses include `Retry-After` seconds; `api_busy` uses one second.
Requests have a 60-second deadline covering queueing, body reading and execution.
A `504 api_operation_timed_out` may follow a RouterOS write that already took
effect; reconcile the state before retrying. Do not busy-loop or replay uncertain
writes. JSON operational bodies are limited
to 16 KiB, and bulk previews accept at most 25 rows.

A timed-out request can update its token's last-used time and request count
without reaching the final API outcome audit event. Those counters record
authenticated attempts; they do not prove that a business action completed.

Revocation waits for an already-running API operation; that operation may
complete. Queued and later requests recheck expiry/revocation. After revocation
is acknowledged, the token cannot begin another authorized operation.

## Request conventions

- Use `Content-Type: application/json` for JSON request bodies. Bearer requests
  do not need browser CSRF headers or a cookie jar.
- Unix timestamps are UTC seconds. Calendar-day usage buckets and History date
  filters use UTC.
- Large traffic counters are decimal **strings**, preserving integers beyond
  JavaScript's safe-number range. Do not parse them through floating point.
- Optional data can be `null` or unavailable. Missing RouterOS information does
  not mean zero traffic or a disconnected session.
- A successful preview performs no RouterOS mutation. Execution uses explicit
  individual operations; a multi-user batch is not an atomic transaction.

### Preserve account identity

A username can be deleted and recreated. Read the current immutable `account_id`
and include it as `X-VPN-Account-Id` when modifying that account. A replacement
must be read and reviewed again rather than silently receiving an old change.
Groups and notes also require their expected account ID and revision in the
JSON body. A stale revision is a conflict, not a request to overwrite.

### Interpret verified and uncertain results

RouterOS writes are checked by reading their resulting state. A timeout or
`*_unverified` response may follow a change that reached the router. Read the
current state before retrying. Do not automatically replay password changes,
deletion, user creation or disconnection after an uncertain result.

Suspending prevents new VPN connections. Ending existing tunnels additionally
requires the explicit disconnect option. Disconnect alone allows an enabled,
unexpired client to reconnect. Clearing or extending expiry does not activate a
suspended account. Account expiry enforcement needs the portal running and
RouterOS reachable; outages delay router-side enforcement until a retry.

Changing a user's password synchronizes the portal and verified RouterOS
credential. The client must sign in with the new password and download/import a
fresh profile; a previously downloaded profile keeps its old password.

## Automation examples

These POSIX-shell examples use `curl` and `jq`. Set `PORTAL_ORIGIN` to your own
HTTPS origin, without a trailing slash, and load `PORTAL_API_TOKEN` from your
private secret store. Other environment variables below identify values you
have already reviewed. Do not enable shell tracing or log request bodies that
contain passwords or private notes.

```sh
export PORTAL_ORIGIN='https://portal.example.com'
# Load PORTAL_API_TOKEN privately; do not paste it into a public script.
api() {
  curl --silent --show-error --fail-with-body \
    -H "Authorization: Bearer $PORTAL_API_TOKEN" \
    -H 'Content-Type: application/json' "$@"
}
api "$PORTAL_ORIGIN/api/v1/info"
api "$PORTAL_ORIGIN/api/v1/health-diagnostics"
api "$PORTAL_ORIGIN/api/v1/vpn-users"
```

`info` reports this token's ID, name, public prefix, scopes, expiry and rate
limit. User inventory contains live RouterOS observations. For immutable IDs,
read managed-account metadata with `groups:read`:

```sh
export VPN_USERNAME='demo-user'
metadata=$(api "$PORTAL_ORIGIN/api/v1/vpn-user-metadata/$VPN_USERNAME")
account_id=$(printf '%s' "$metadata" | jq -er .account_id)
api -X PATCH -H "X-VPN-Account-Id: $account_id" \
  --data '{"enabled":false,"disconnect_sessions":true}' \
  "$PORTAL_ORIGIN/api/v1/vpn-users/$VPN_USERNAME/state"
# Activate after a separate review:
api -X PATCH -H "X-VPN-Account-Id: $account_id" --data '{"enabled":true}' \
  "$PORTAL_ORIGIN/api/v1/vpn-users/$VPN_USERNAME/state"
```

For creation or password replacement, generate JSON with a proper serializer.
Set `VPN_EMAIL` and `VPN_NEW_PASSWORD` privately; do not interpolate unescaped
values into JSON. The `jq` environment form below avoids placing the password
in `jq`'s process arguments. Creation needs `users:write`; replacement needs
`users:password`. Each can return an uncertain result requiring reconciliation.

```sh
jq -n '{username:env.VPN_USERNAME,email:env.VPN_EMAIL,
  password:env.VPN_NEW_PASSWORD,password_confirmation:env.VPN_NEW_PASSWORD}' |
  api -X POST --data-binary @- "$PORTAL_ORIGIN/api/v1/vpn-users"
jq -n '{password:env.VPN_NEW_PASSWORD,
  password_confirmation:env.VPN_NEW_PASSWORD,disconnect_sessions:true}' |
  api -X PUT -H "X-VPN-Account-Id: $account_id" --data-binary @- \
    "$PORTAL_ORIGIN/api/v1/vpn-users/$VPN_USERNAME/password"
unset VPN_NEW_PASSWORD
```

New passwords for portable saved-login profiles must contain 12–127 printable
ASCII characters and cannot contain `</auth-user-pass>`. The API does not export
a profile afterward; the user downloads it through their own portal session.
Use `PATCH .../{username}/expiry` with `{"expires_at":null}` to clear expiry, or
a future UTC Unix second to set it. `DELETE .../{username}` returns `204` after
verified removal and revokes that account's VPN access.

### Groups, notes and reviewed policy assignment

```sh
api -X POST --data '{"name":"Staff"}' "$PORTAL_ORIGIN/api/v1/user-groups"
api --get --data-urlencode 'q=handover' --data-urlencode 'limit=100' \
  "$PORTAL_ORIGIN/api/v1/vpn-user-metadata"
api --get --data-urlencode "group_id=$GROUP_ID" \
  "$PORTAL_ORIGIN/api/v1/vpn-user-metadata"
```

Search matches literal username, email, group name and private notes; `%` and `_`
are ordinary search text. Use `group_id=ungrouped` for unassigned accounts and
`after=<last username>` with `next_after` for keyset pagination. Groups are capped
at 100, names at 64 characters, notes at 2,000 characters, and metadata pages at
100 users. Notes are plain text; do not interpret them as HTML.

Read fresh metadata and update it using both optimistic identity and revision:

```sh
metadata=$(api "$PORTAL_ORIGIN/api/v1/vpn-user-metadata/$VPN_USERNAME")
printf '%s' "$metadata" | jq --arg group "$GROUP_ID" \
  '{expected_account_id:.account_id,expected_revision:.revision,
    group_id:$group,notes:"Deployment contact confirmed"}' |
  api -X PUT --data-binary @- \
    "$PORTAL_ORIGIN/api/v1/vpn-user-metadata/$VPN_USERNAME"
```

Use explicit `group_id:null` to remove membership. Renaming a group uses
`PUT /user-groups/{id}` with `{name,expected_revision}`; deletion uses the same
path and `DELETE` with `{expected_revision}`. Deletion preserves users and notes
and clears membership. A stale revision must be read/reviewed again.

Read `/access-policies` for policy definitions and available profiles. Creating
or updating a policy uses `{name,base_profile,upload_mbps,download_mbps,
session_minutes}`; the optional limits can be `null`. Rates are 1–100,000 Mbps,
session limits 1–10,080 minutes. Both operations return `200` with the policy.
A definition does not silently change existing users. Profile assignments use
`PATCH /vpn-users/{username}` with `{"profile":"reviewed-profile-name"}` and
its immutable account header.

For a batch, first `POST /vpn-users/bulk/preview`:

```json
{"action":"profile","profile":"reviewed-profile-name","rows":[{"username":"demo-user"}]}
```

The preview returns per-row validation and current `account_id`, with a maximum
of 25 rows. Review every row and compare its ID to the selected metadata ID.
There is no bulk-apply API: execute each approved operation individually using
its expected account header. Do not truncate a larger group silently. Other
preview actions are `import`, `suspend`, `activate` and `expiry`; imports include
email and password and must be kept private.

### Usage, audit and device metadata

```sh
api --get --data-urlencode 'days=30' "$PORTAL_ORIGIN/api/v1/usage"
api --get --data-urlencode 'state=observed' --data-urlencode 'limit=50' \
  "$PORTAL_ORIGIN/api/v1/connection-history"
api --get --data-urlencode 'outcome=failure' --data-urlencode 'limit=50' \
  "$PORTAL_ORIGIN/api/v1/audit-history"
api --get --data-urlencode "username=$VPN_USERNAME" \
  "$PORTAL_ORIGIN/api/v1/audit-history/export.csv" > audit.csv
api "$PORTAL_ORIGIN/api/v1/vpn-users/$VPN_USERNAME/devices"
```

Usage supports 7/30/90 days or `period=month` for the current UTC calendar month.
Connections accepts 1/7/30/90/180 days, observed/ended/uncertain state and a
`next_before` pagination cursor. Audit accepts action/outcome/actor-or-target
username filters and inclusive `from`/`until` UTC dates. Follow `next_before` for
more audit pages. CSV requires its separate export scope, exports at most 10,000
retained filtered events, and neutralizes spreadsheet formula prefixes.

Device issuance is optional and fails closed unless the deployment has verified
certificate/revocation capabilities. `POST .../{username}/devices` takes
`{"device_name":"Work laptop"}` plus an `Idempotency-Key` header containing
16–128 ASCII letters/digits/`_`/`-`. Keep the same key and name when recovering an
uncertain issuance; a new key starts another operation. The result is metadata,
not a credential profile. `DELETE .../{username}/devices/{device_id}` revokes the
specified registration after existing ownership checks.

### Server setup and Telegram

`GET` or bodyless `POST /routeros/openvpn/setup` returns a read-only plan from the
operator's existing private deployment settings. Review `actions`, `conflicts`,
`notes`, `applicable` and `plan_id`. Applying uses
`POST /routeros/openvpn/setup/apply` with `{"plan_id":"<reviewed current ID>"}`;
a stale plan is rejected. This is not an arbitrary RouterOS command API. It
manages the portal-owned pool/profile/listener, not firewall, routes,
certificates or management users.

Read Telegram settings first, preserve the current `revision`, and send only
the rule fields below when changing them:

```json
{"revision":0,"enabled":true,"router_alerts":true,"storage_alerts":true,
 "certificate_alerts":true,"account_expiry_alerts":true,"storage_min_mib":128,
 "certificate_days":14,"account_expiry_days":7,"cooldown_minutes":60}
```

Replace `revision` with the freshly read value; do not copy this example's zero
onto existing settings. Enabling or testing requires a privately configured bot
and browser-paired recipient. The API cannot change the recipient or supply a
bot token. Supplying a non-null `recipient_pairing_id` is rejected with
`api_telegram_pairing_browser_only`. A bodyless `POST /notifications/telegram/test` sends an actual message
and returns `204` on success; a 60-second test cooldown and delivery backoff
still apply. Notification rules start disabled.

## Observation limits

Usage totals and Connections history are observations, not billing records or
packet capture. Collection samples every 30 seconds. Short sessions between
polls, collection gaps, ambiguous attribution and counter resets may exclude
traffic. Existing closed history and measured traffic remain distinct from live
tunnel counters. The API does not collect browsing destinations or packet
contents, and cannot reconstruct traffic from before collection began.

Groups are organizational metadata. Assigning a group does not automatically
apply a RouterOS access policy. Use the supported explicit profile-assignment
operation after reviewing the selected immutable accounts.

## Handle failures

Check the HTTP status before processing a success payload. Application errors
use a machine-readable `error` code. A malformed body, unsupported media type or
request-size rejection can come from the HTTP framework, so clients must also
handle non-JSON error bodies.

| Status | Integration behavior |
| --- | --- |
| `400`, `415`, `422` | Correct the query, body or media type before retrying. |
| `401` | Obtain a valid, unexpired, unrevoked token; do not retry indefinitely. |
| `403` | Review the token's scopes and the requested operation. |
| `404` | Check the supported path/method and whether the target exists. |
| `409` | Read current account identity, revision and lifecycle state; review again. |
| `413` | Reduce the request size or batch. |
| `429` | Back off according to the response and retry policy. |
| `500`, `503`, `504` | Check dependency health; reconcile uncertain writes before retrying. |

Keep response logs free of credentials and private user notes. Rotation means
creating a replacement token, updating the integration, checking it, then
revoking the previous token. RouterOS administrative credentials remain private
deployment configuration; they are not returned by the management API.

Bearer authentication errors are `api_authentication_required` (missing header)
or `api_token_invalid` (malformed, invalid, expired or revoked). Missing scope is
`api_scope_required`; an unsupported method/path is `api_route_not_available`.
Invalid encoded paths return `api_path_invalid`, and credential query parameters
return `api_credentials_in_query_forbidden`. Limits use `api_rate_limited` or
`api_busy`. Owner token validation errors use `api_token_name_invalid`,
`api_token_scopes_invalid`, `api_token_expiry_invalid`,
`api_token_limit_reached` and `api_token_not_found`. Business operations retain
their existing specific error codes; see the schema and endpoint descriptions.
