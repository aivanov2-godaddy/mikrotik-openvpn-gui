# Task 02 — Owner and client login

## Requirements

- One owner account for `wanted@wanted.sx`; first-run setup requires a high-entropy one-time setup token and stores only an Argon2id hash for the owner password.
- Client credentials are created alongside RouterOS VPN users. Store only a password hash locally; never log or return the password.
- Accept username or email for client login. Enforce role and ownership checks on every route.
- Use server-side sessions in the existing private Redis, secure HttpOnly SameSite cookies, CSRF protection, session rotation on login, expiry, logout/revocation, and rate limits.
- No Cloudflare Access dependency for app identity and no email-code workflow.

## Acceptance

- Owner reaches only owner views; clients see only their own profile and status.
- Invalid credentials, expired sessions, CSRF failures, and rate limits fail closed with clear UI states.
- Session and DB outage behavior is tested; secrets do not appear in logs.
