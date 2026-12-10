# Task 06 — UI, accessibility, and live updates

## Requirements

- Build one focused owner dashboard and one client profile page; no legacy operator-console navigation.
- Clients see only their own connected/offline state and RouterOS session uptime. The portal polls every 15 seconds and never returns another username or router inventory to a client.
- Keep the production website at `https://vpn.wanted.sx`.
- Match MikroTik RouterOS/WebFig's compact utility feel with crisp gray surfaces and restrained red accents, while keeping the portal flow very simple and intuitive.
- Use consistent, relevant inline SVG icons with text labels. Avoid decorative Unicode glyphs and do not display unverified connection state.
- Provide a dedicated SVG browser favicon that matches the portal's router mark and red accent.
- Mobile-first layout, readable status, keyboard access, focus handling, reduced motion, and accessible dialogs/forms.
- Add/delete forms show progress, success, validation, and RouterOS errors inline. No silent no-op.
- Keep status current without manual refresh. Current implementation polls owner inventory and the client-only status endpoint every 15 seconds; server-sent events remain a future optimization.
- Keep implementation detail and deployment warnings out of end-user workflows unless needed for a clear decision.
