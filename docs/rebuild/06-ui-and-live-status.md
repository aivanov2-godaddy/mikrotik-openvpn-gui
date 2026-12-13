# Task 06 — UI, accessibility, and live updates

## Requirements

- Build one focused owner dashboard and one client profile page; no legacy operator-console navigation.
- Clients see only their own connected/offline state and RouterOS session uptime. The portal polls every 15 seconds and never returns another username or router inventory to a client.
- The website uses the hostname selected by its deployment owner through DNS, proxy, and TLS configuration; keep all portal URLs relative so any domain owner can use the same build.
- Match the supplied WinBox reference's compact utility feel with charcoal surfaces, cool gray dividers, and restrained blue focus accents, while keeping the portal flow simple and intuitive.
- Use consistent, relevant inline SVG icons with text labels. Avoid decorative Unicode glyphs and do not display unverified connection state.
- Provide a dedicated SVG browser favicon that matches the portal's router mark and WinBox blue accent.
- Mobile-first layout, readable status, keyboard access, focus handling, reduced motion, and accessible dialogs/forms.
- Add/delete forms show progress, success, validation, and RouterOS errors inline. No silent no-op.
- Keep status current without manual refresh. Current implementation polls owner inventory and the client-only status endpoint every 15 seconds; server-sent events remain a future optimization.
- Keep implementation detail and deployment warnings out of end-user workflows unless needed for a clear decision.

## Optional WAN byte counters

Set `ROUTEROS_WAN_INTERFACE` to the exact, case-sensitive RouterOS interface **name** to show the cumulative **Tx/Rx Bytes** pair between RAM and uptime in the owner's footer. Interface comments and display descriptions are not identifiers. The setting is optional and deployment-specific; no interface or domain is built into the application.

The existing 15-second owner refresh reads only `name`, `tx-byte`, and `rx-byte` for that interface through a filtered REST GET. These are RouterOS-reported interface totals, rather than traffic rates or a VPN user's usage. They can reset when RouterOS resets the counters. See MikroTik's [interface counter reference](https://manual.mikrotik.com/docs/cli-reference/interface/) and [REST property/filter documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/47579162/REST%20API).

The API preserves valid unsigned 64-bit counters as decimal strings. Each half of the footer pair uses decimal GB (1,000,000,000 bytes), switching independently to TB at 1,000 GB (1,000,000,000,000 bytes), with two decimal places. Missing configuration, an unmatched or ambiguous name, a denied/unavailable statistics read, or invalid values leaves the relevant reading unknown. The rest of the owner inventory continues to work, and clients cannot access these global WAN readings. Connection failures clear the footer, and older responses cannot overwrite a newer refresh or another account's view.

## Current UI checkpoint

- The authenticated owner workspace follows the supplied WinBox reference: a compact MikroTik wordmark/header, charcoal surfaces, icon sidebar, open-section tabs, restrained action toolbar, dense RouterOS-style tables, and a bottom status bar. The workspace selector names the OpenVPN workspace and the router identity appears once.
- A local, loopback-only preview rendered the owner overview and VPN user table with synthetic RouterOS data at a 1440px desktop viewport and a 320px narrow viewport. The sidebar collapses on narrow screens so the view tabs remain the single visible navigation row; the 320px document width matched the viewport width, and the browser console had no errors. This is synthetic-data browser evidence, not a physical-device or live-portal acceptance.
- The owner toolbar shows the current section once and places the primary Add user action alongside it. The bottom status bar reports router/version details only after a successful inventory response; failures are labeled unverified. The client still sees a focused connection-status page.
- The OpenVPN server row has its own readiness badge, separate from RouterOS connectivity. `Add user` remains disabled unless the live inventory identifies exactly one enabled, named OVPN server that does not require client certificates; the server row also shows its certificate policy. If the inventory becomes unverified, the add form closes and the action is disabled.
- A dedicated SVG favicon uses the router mark and accent color.
