# Task 07 — Durable state and private Redis

- SQLite on a persistent RouterOS container mount stores owner/client email mappings, Argon2id hashes, and profile ownership metadata only.
- RouterOS remains authoritative for VPN users, certificates, active sessions, and OpenVPN settings.
- Use a private Redis service only for server-side sessions, rate-limit counters, and event fan-out. The supplied Compose and RouterOS App definitions create Redis alongside the portal and do not publish port 6379 on the host or router.
- The supported deployment has two containers: the portal and private Redis. SQLite runs inside the portal process on its persistent data volume, so a separate database container is not needed.
- Login rate-limit keys contain hashes rather than raw identities or peer IPs. Counters expire after 15 minutes; the app repairs a missing TTL if the first expiry command fails. Rate limits cover both normalized identities and the immediate TCP peer, with IPv6 grouped by /64; forwarded headers are not trusted by default.
- Application startup must identify Redis connectivity clearly. Durable user state must survive Redis restart; session loss should require sign-in, not recreate accounts.
