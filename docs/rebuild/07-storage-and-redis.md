# Task 07 — Durable state and existing Redis

- SQLite on a persistent RouterOS container mount stores owner/client email mappings, Argon2id hashes, and profile ownership metadata only.
- RouterOS remains authoritative for VPN users, certificates, active sessions, and OpenVPN settings.
- Use the already-existing private Redis only for server-side sessions, rate-limit counters, and event fan-out. Do not rotate its password or expose its port publicly.
- Application startup must identify Redis connectivity clearly. Durable user state must survive Redis restart; session loss should require sign-in, not recreate accounts.
- Current Redis host/container/network location has not been reverified after the RouterOS containers were removed.
