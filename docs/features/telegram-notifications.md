# Telegram notifications

Notifications use an operator-owned, dedicated Telegram bot. There is no shared
project bot or built-in operator domain, chat ID or credential. Email and other
delivery services are not used.

Optional [private Telegram management](telegram-management.md) adds an operator-only
menu using a scoped portal API token and a verified numeric Telegram user ID.
Notification recipient pairing does not grant management access.

## Set up the bot

1. In Telegram, open the verified [@BotFather](https://t.me/BotFather), send
   `/newbot`, choose **Mikrotik OpenVPN GUI**, and choose an available username
   ending in `bot`. Registration and username availability belong to Telegram;
   the portal cannot register a bot through the Bot API.
2. Set its description and profile picture in BotFather. The repository's bot
   artwork can be used as the profile picture. This is your own portal bot;
   avoid implying that it is an official MikroTik or OpenVPN service.
   Suggested username: `MikrotikOpenVPNGUI_bot` if Telegram offers it. Suggested
   description: “Private notifications from your MikroTik OpenVPN portal.”
   Download the [1024px JPEG icon](../../static/telegram-bot-avatar.jpg) for
   `/setuserpic`; the [vector source](../../static/telegram-bot-icon.svg) is
   included. The icon is original project artwork.
3. Store the token in a private, read-only container secret file and set
   `TELEGRAM_BOT_TOKEN_FILE` to that file's container path. Restart the portal to
   load the token. Never commit the token, place it in an image, or paste it into
   an issue. The bot token is not stored in SQLite or returned by an API.
   With Compose, put the file in your existing `PORTAL_SECRETS_DIR` (default
   `./secrets`) as `telegram-bot-token`, make it readable by container UID10001,
   and add `TELEGRAM_BOT_TOKEN_FILE=/run/secrets/telegram-bot-token` to your private
   `.env`. Recreate the portal container; Redis needs no change.
   On RouterOS, place the token in the existing private secrets source directory
   and add that same `_FILE` variable to the portal's environment list, pointing
   to its read-only mounted location. Do not put the token value in an environment
   entry, terminal transcript, repository or screenshot. No incoming port is needed.
   The portal container must resolve `api.telegram.org` and reach it over outbound
   HTTPS on TCP443. Verify the container's DNS setting and your existing outbound
   routing, firewall and source NAT policy; apply any required NAT only to the
   portal's address and your WAN interface. Keep Redis private. On RouterOS,
   verify secret-file permissions inside the container, as SFTP attributes can
   differ from the native filesystem metadata.
4. As the portal owner, open **Notifications** and follow the four numbered cards:
   **1) Confirm sensitive changes** with your current portal owner password,
   then **2) Connect Telegram**. Open the generated link and tap **Start**.
   If Telegram Web opens an existing chat or sends only `/start`, use **Copy command**
   in the portal and send the complete `/start <code>` command to the bot. The bot
   stays silent during pairing; use **Check chat** in the portal to see the result.
5. Return to the portal and check the connection. Verify the detected private
   recipient, then **3) Save settings** with your alert preferences and
   **4) Send a test message** using the dedicated button. Check your private
   Telegram chat for the test. An already saved recipient does not need pairing
   again. Confirmation lasts five minutes; return to step 1 if requested.
   While a new pairing is pending, save it or refresh to discard it before testing.
   Test messages work even when automatic alerts are disabled. A Telegram username
   by itself cannot authorize private-message delivery.

Use a dedicated bot without a webhook or another polling integration. Pairing
checks that no webhook exists and never removes one. Starting a new pairing
discards the dedicated bot's old incoming-message backlog. Only an exact,
short-lived pairing command from a private chat is accepted. Unrelated messages
are neither acted on nor returned to the browser. The pairing is bound to the
current owner browser session and settings revision, expires after ten minutes,
and must be explicitly saved. It does not survive a portal restart.

## Available alerts

- RouterOS management becomes unreachable and subsequently responds again.
  This reports management reachability; it does not prove that VPN tunnels are
  down or that Internet connectivity has failed.
- Free space on the portal database filesystem falls below the selected MiB
  threshold. This does not measure a particular container's storage quota.
- The configured local portal TLS certificate approaches expiry or has expired.
  When TLS terminates outside the portal, this local certificate check cannot
  inspect that external certificate. VPN server certificate expiry is separate.
- Active portal-managed accounts approach their configured expiry dates. This
  is an aggregate count, without passwords, profile contents or account emails.

The worker checks approximately once a minute while the portal runs. Settings
default to disabled. The bot is outbound-only: it cannot run router commands,
change users or remotely administer the portal. Owner-only configuration, pairing
and test actions require CSRF validation and recent owner authentication. Staff
administrators and VPN clients cannot inspect these settings or send messages.

## Delivery and limits

SQLite stores cooldown state and a bounded outbox, so a restart does not resend
every warning. Active warnings repeat only after the configured cooldown; brief
flapping does not bypass that cooldown. Router recovery produces one recovery
message after an alert state. Pending warnings are discarded when resolved.
Saving settings clears pending jobs and starts a fresh observation baseline;
old-recipient jobs cannot be dispatched after that save in the supported single
portal process. Concurrent stale settings saves are rejected by revision.

At most one queued operational notification is attempted per minute. Jobs expire
after one day, the outbox is capped at 100, transient failures use exponential
backoff, Telegram's `retry_after` is honored, and delivery stops after five
attempts. A request timing out after Telegram accepted it can result in a
duplicate retry; Telegram does not provide an idempotency key for `sendMessage`.
Test messages have a separate persistent one-minute cooldown. Status in the
portal records accepted sends, pending retries and failed delivery, without raw
Telegram response text or request URLs.

Alerts cannot be delivered while the router hosting the portal has lost power,
the portal is stopped, or its Internet connection cannot reach Telegram. An
external monitor is needed for alerts about those complete outages. No incoming
Telegram port, webhook, inbound firewall rule or separate notification container is needed.

Official references: [bot creation and management](https://core.telegram.org/bots/features#botfather),
[Telegram Bot API](https://core.telegram.org/bots/api).
