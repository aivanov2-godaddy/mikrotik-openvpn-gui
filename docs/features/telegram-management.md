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

Complex operations use prompted JSON matching the API schema. Follow the bot's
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
