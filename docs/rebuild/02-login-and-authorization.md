# Task 02 — Owner and client login

## Requirements

- One owner account using the deployment's `OWNER_EMAIL`; first-run setup requires a high-entropy one-time setup token and stores only an Argon2id hash for the owner password.
- Client credentials are created alongside RouterOS VPN users. Store only a password hash locally and never log passwords. The explicit client-only, CSRF-protected ready-to-import export may return that client's verified RouterOS password inside its private, non-cached attachment. Inventory, session JSON, and the GET profile download never return it.
- Accept username or email for client login. Enforce role and ownership checks on every route.
- Use server-side sessions in the private Redis service deployed alongside the portal, secure HttpOnly SameSite cookies, CSRF protection, session rotation on login, expiry, logout/revocation, and rate limits.
- Login attempts are limited to 10 per normalized identity and 100 per immediate TCP peer in the 15-minute counter window. Redis stores only hashes of identities and source addresses; IPv6 sources are grouped by /64. Forwarded-IP headers are not trusted without a verified proxy boundary. Clients behind the same immediate proxy share its source counter.
- If a Redis login counter exists without an expiry after a transient `EXPIRE` failure, the next attempt repairs its 15-minute TTL before continuing.
- Reserve the configured `OWNER_EMAIL` so a client account cannot collide with the owner-first sign-in lookup.
- Before allowing client login or returning client VPN status, device lists, or profile bytes, re-read RouterOS and require an enabled OVPN secret whose exact `.id`, username, and portal ownership marker match the active local account. RouterOS read failure or account mismatch fails closed.
- No Cloudflare Access dependency for app identity and no email-code workflow.

## Acceptance

- Owner reaches only owner views; clients see only their own profile and status.
- Invalid credentials, expired sessions, CSRF failures, and rate limits fail closed with clear UI states.
- Session and DB outage behavior is tested; secrets do not appear in logs.
