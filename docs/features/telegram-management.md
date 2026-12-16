# Private Telegram management

Use the portal's existing Telegram bot to manage the same features exposed by
the [management API](management-api.md). The bot runs inside the portal; no
extra container, incoming port or webhook is needed. It uses a dedicated scoped
API token and the same API authorization, revocation, rate limits and audit path.

## Enable for one operator

1. Configure the dedicated bot as described in [Telegram notifications](telegram-notifications.md).
2. In **API**, confirm your owner password and generate a named token. Select
   the operations this bot should perform and choose its expiry. Save the secret
   in a private file, rather than in source code or an environment value.
3. Verify your **numeric Telegram user ID** and its private chat. A Telegram
   username is a display name and never grants management access.
4. Mount the API token file read-only and set these two portal settings:

   ```dotenv
   TELEGRAM_MANAGEMENT_TOKEN_FILE=/run/secrets/telegram-management-api-token
   TELEGRAM_MANAGEMENT_USER_ID=123456789
   ```

   Replace the example ID with your verified positive numeric ID. With Compose,
   put the file in `PORTAL_SECRETS_DIR`, alongside your other private secrets.
   On RouterOS, add a dedicated read-only mount for its private source directory.
   Make its directory mode `0700`, file mode `0400`, and owner UID/GID `10001`.
   Verify these native permissions inside the container; SFTP attributes alone
   can differ from the actual filesystem permissions.
5. Recreate/restart the portal to load the settings. Open your private bot chat
   and send `/menu` or `/start`. The management menu is available only in the
   configured operator's private chat. Missing configuration leaves management
   disabled.

Do not run a second update poller against the same bot. The portal's single
consumer handles notification pairing and management together. The initial
activation establishes a fresh update boundary; old queued commands are not
executed. Startup with a different bot or a long-idle update stream establishes
a new boundary too.

## Menus and permissions

The menu is derived from the configured API token's current permissions.
Read and write permissions remain independent.

The bot shows a persistent, compact two-column category keyboard at the bottom
of the chat. Contextual actions use one-time inline buttons with **Back**,
**Menu**, **Cancel** and **Confirm** where applicable. Users starts with
**View users** and **Add user**; account changes and advanced tools have their
own smaller menus. Keyboard text only navigates: it cannot authorize a change.

Use `/menu` to start over, `/help` for examples and `/cancel` to discard pending
input or a confirmation. Supported requests include “Show users”, “Can you add
me a new VPN user?”, “Router status” and “How do I download my profile?”.
“Show connected users” opens Usage & sessions so you can choose the relevant
observations; it does not claim that sampled history is a live connection list.
This is a deterministic portal-specific help and navigation feature. It uses no
external AI service, and ambiguous or negated requests do not start a change.

Information opens directly as a report; it never requires replying with JSON.
Usage starts with **30 days** and offers **7 / 30 days**, matching the existing
usage API. Connection history starts with **7 days**, up to **25 observations**
per page, and offers **1 / 7 / 30 days**. **Older observations** retains the chosen
period; choosing another period starts at its latest page. Audit history starts
with up to **25 events** and offers **Older events** when another page exists.
CSV export opens directly and retains its separate filtered-history export cap.
The account-metadata report starts with an empty search and up to 25 accounts.

Device information and individual notes open an account picker, not a username
reply form. Each picker page has at most eight account buttons and does not
select the first account automatically. Notes uses the metadata API's actual
pagination. Device selection additionally requires `users:read` to list eligible
portal-managed accounts; the bot explains this permission if it is missing.
Names are refreshed on each page. Every selection and report button remains
one-time, short-lived, bound to its bot message, and checked against the token's
current permissions. Reading information never invokes a change or confirmation.

**Add user** asks for username, email and password one field at a time using
Telegram's reply prompt. Reply to that exact prompt. The three input steps expire
five minutes after starting, and the final one-time review has a separate
five-minute expiry. The create API uses the router's default profile and starts
with no portal expiry. Profile and expiry changes remain separate explicitly
confirmed operations; creation does not silently chain extra writes.

Replies use bounded plain-text cards with labels, statuses and UTC dates.
Connection status and access state are shown independently. Missing or unavailable
data stays unknown. Traffic uses decimal GB, changing to TB at 1,000 GB; sampled
usage and connection history retain their coverage limitations. Lists show the
number returned in that response, not an invented global total.

**Full data** exports the recursively redacted result of the earlier request;
it does not fetch again. Small exports stay in bounded temporary zeroized memory
for a one-time, message-bound button with a five-minute expiry and a fresh API
permission check. Larger information results keep their readable summary and
direct you to the portal or narrower filters; JSON documents are not sent
automatically for reads. Larger change results retain the protected document
path within the 1 MiB export limit. CSV history
exports preserve the API's filtering, retained-history cap and formula protection.
Exports may contain private operational metadata. Free-text notes should never
be used to store passwords or secrets.

Management messages and documents are spaced at least one second apart.
Notification alerts share Telegram's persistent 429 pause but can still collide
with management traffic; this spacing is not a guarantee against Telegram rate
limits. A rejected or uncertain business change is never automatically retried.

| Category | Operations |
| --- | --- |
| VPN users | List users/inventory; create, edit, suspend/activate, expire, disconnect, delete and change passwords |
| Devices | List registrations; issue and revoke registrations when the configured RouterOS lifecycle backend supports them |
| Access policies | Read available profiles; create, change and delete policy definitions |
| Groups and notes | Read and change groups, memberships and private account notes |
| Usage and sessions | Read sampled traffic usage and observed connection history |
| History | Read audit events and export their CSV |
| Diagnostics | Read portal, router, Redis, database, storage and certificate diagnostics |
| VPN server setup | Read the configured plan, preview changes, and explicitly confirm an eligible plan before applying it |
| Telegram alerts | Read rules, change rules for an already paired recipient, or send an explicit test when the token grants the corresponding permissions |

Advanced changes use prompted JSON matching the API schema. Follow the bot's
field instructions; the **Cancel** button abandons the current form. Unsupported device or
server operations return the same capability/configuration errors as the portal.
The bot cannot bypass RouterOS lifecycle checks or mint credentials with broader
permissions.

## Confirmation, credentials and history

Changes require a preview and a one-time **Confirm** button. Confirmations are
bound to the configured user, private chat, bot message and short-lived in-memory
request. Old, forwarded, edited, group, channel, business, guest, inline or foreign
callbacks do not authorize actions. A restart discards pending forms and buttons.
Telegram command-menu visibility is separate from these authorization checks.

The poller checkpoints an update before dispatch. A confirmed change is never
automatically replayed after a timeout or transport uncertainty: check the portal's
current state and History before deciding whether to submit another change.

Pending credential-bearing form bodies use temporary, zeroized in-memory buffers;
they are never stored in the polling checkpoint or application logs.
Password-bearing incoming messages are deleted on a best-effort basis and are
not echoed in previews or results. Telegram still transports those messages;
use the portal directly if you do not want a password handled through Telegram.
The bot does not return existing VPN passwords or ready-to-import profiles.

Every operation passes through the bearer API, so revoking its token immediately
blocks later operations. Per-token limits are **300 requests per minute**, with
the shared admission limits documented in the API guide. History attributes API
actions to the token ID. Replacing the token or allowlisted numeric ID requires
updating the private deployment configuration and restarting the portal.

The interaction follows Telegram's documented
[custom keyboard and command guidance](https://core.telegram.org/bots/features)
and [reply prompts and callback acknowledgements](https://core.telegram.org/bots/api).
Keyboard visibility and command scope are conveniences; the backend still checks
the numeric identity, private chat, current API scopes and one-time confirmations.
