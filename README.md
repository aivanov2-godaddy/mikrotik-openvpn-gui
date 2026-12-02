# MikroTik OpenVPN GUI

[![CI](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/workflows/ci.yml/badge.svg)](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/workflows/ci.yml)

MikroTik OpenVPN GUI is a self-hosted, WinBox-inspired control plane for an
OpenVPN service on RouterOS 7. It is not a visual-only UI: it deploys the
dashboard container, validates the router connection, and applies the selected
user, device-profile, policy, rate-limit, schedule, and access changes through
RouterOS while RouterOS remains the source of truth for identities,
certificates, sessions, and traffic policy.

> [!IMPORTANT]
> The current installer provisions and configures the dashboard around an
> existing RouterOS OpenVPN server, PPP profile, and CA. For an otherwise empty
> supported router, the optional **OpenVPN foundations** planner can generate a
> reviewable CA, server-certificate, address-pool, PPP-profile, and OpenVPN
> server plan. It never applies commands automatically, changes the normal
> installation path, or stores secrets in the public project. Review every
> generated RouterOS command before applying it and test on an isolated canary
> device where practical.

## Highlights

- Authenticate administrators against RouterOS; no second dashboard-password database.
- Add, edit, suspend, duplicate, and remove VPN users.
- Add a VPN user with a username and password, then download a ready-to-import
  `.ovpn` profile. The basic workflow needs no separate private-key password.
  Each profile has its own client certificate; keep the downloaded file private.
- Migrate a CA safely: discover legacy client certificates, issue a replacement
  without disconnecting the device, track the replacement locally, then revoke
  the legacy identity only after the new profile has been tested.
- Onboard phones and tablets with short-lived QR hand-offs or ZIP downloads.
- Inspect active sessions, traffic counters, source addresses, and connection history.
- Apply simple access presets: device limits, expiry, schedule, speed, DNS, and quota.
- Reuse built-in or custom policy templates; preview selected users before an auditable, checkpointed apply.
- Select filtered users for a review-first bulk suspend, revoke, or tag action;
  retry safely and inspect per-user outcomes without exposing secrets.
- Save reusable, router-local user views containing only query, status, and tag
  filters; view definitions never enter the public image or repository.
- Review one read-only service-health view for RouterOS REST, OpenVPN, profile issuing, certificate, storage, and capacity readiness with safe next steps.
- Keep dashboard metadata and sanitized audit events in SQLite; do not store VPN passwords or private keys.
- Deploy the immutable architecture-specific image: `arm64` is the observed production architecture; `amd64` is built and smoke-tested for CHR/x86 evaluation. The [compatibility matrix](docs/INSTALLATION.md#compatibility-and-support-matrix) distinguishes CI evidence from hardware verification.

### Enterprise operations foundations

The current development line adds a capability-gated administrator session
center, short-lived read-only API tokens, live SSE connection events, profile
diagnostics, immutable release verification, segmentation planning, and a
redacted compliance export. These are designed for safe operations: break-glass
recovery and network changes produce reviewable plans, while metrics and audit
exports omit credentials, tokens, private keys, profiles, CA material, and
RouterOS configuration. A web-app manifest and reduced-motion styles keep the
same workflows usable on mobile without introducing a native client.

### Administrator roles

RouterOS remains the identity source. After a successful sign-in, the dashboard
maps the RouterOS group to one of five roles: **Owner** (full control),
**Security operator** (certificates, devices, sessions, and security settings),
**Administrator** (users, policies, profiles, and routine operations),
**Auditor** (read-only reports and compliance history), or **Read-only**
(dashboard status). The same capability matrix is enforced by every API route,
not only by the visible buttons. Change History records sign-in success/failure,
role assignment, denied actions, and dashboard-session revocation without
recording passwords, tokens, private keys, certificates, or profile contents.

See [Administrator roles and audit events](docs/OPERATIONS.md#administrator-roles-and-destructive-actions)
and [authentication authorization guidance](docs/SECURITY.md#administrator-authorization)
for the mapping and operational controls.

## Dashboard preview

Representative mock-data views show the dashboard navigation and main operator
screens. They contain no production accounts, addresses, or credentials.

![MikroTik-style dashboard navigation](docs/screenshots/dashboard-navigation.svg)

![VPN dashboard sections](docs/screenshots/dashboard-sections.svg)

## Deployment architecture

The project separates public software delivery from private VPN operation. The
RouterOS scheduler stages an immutable image on the isolated canary and checks
its readiness; it does not promote production. A separate local promotion
controller re-evaluates a fresh passing acceptance report and verifies the
live canary and production images before allowing a production update. RouterOS
remains the system of record for configuration, identities, certificates,
sessions, and audit data.

```mermaid
flowchart TB
    Repo[Public GitHub repo] --> Image[Public GHCR image\nimmutable SHA tag]
    Image --> Scheduler[RouterOS scheduler\non your router]
    Scheduler --> Canary[Canary validation]
    Canary -->|candidate evidence| Gate[Local evidence-gated promotion controller]
    Gate -->|fresh report and exact image match| Production[Production update]
```

![Simple deployment architecture](docs/screenshots/deployment-architecture.svg)

This diagram describes the supported model, not a claim about the current
router installation. Its installed updater and scheduler bindings remain under
reconciliation in [issue #785](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/785).

The supported scheduler operates against router-local persistent mounts, so private
configuration, VPN data, certificates, and audit history never enter GitHub or
the public image.

### What stays private

- RouterOS credentials, environment values, domains, addresses, and Cloudflare settings.
- VPN users, certificates, private keys, generated profiles, SQLite data, and audit history.
- The controller's approved image digest and deployment state.

### What is public

- Source code, documentation, tests, and architecture-neutral container builds.
- The GHCR image and its immutable release metadata; no router-specific
  configuration is baked into the image.

The router-local controller never follows a mutable branch or tag. It keeps the
previous image and persistent mounts available for rollback, and a failed
canary or readiness check leaves production untouched. See
[ROUTER_LOCAL_AUTOMATION.md](docs/ROUTER_LOCAL_AUTOMATION.md) for the exact
promotion and rollback procedure.

## Quick start

1. Start with the illustrated [Getting Started guide](docs/GETTING_STARTED.md) and choose the right public-exposure path before changing the router.
2. Before promoting a new public image, follow the [RouterOS canary acceptance guide](docs/ROUTEROS_ACCEPTANCE.md).
3. Follow the complete [installation playbook](docs/INSTALLATION_PLAYBOOK.md): it includes reviewable RouterOS commands, validation, troubleshooting, rollback, and two explicit scenarios—domain HTTPS with optional Cloudflare, or IP-only OpenVPN with secure dashboard management.
4. Use the [production observability guide](docs/OBSERVABILITY.md) to interpret deployment history, the health timeline, and rollback visibility without exposing router-local data.
5. Review the [accessibility guide](docs/ACCESSIBILITY.md) when validating keyboard, high-contrast, or reduced-motion operation.
6. The offline [Installation Wizard](docs/INSTALL_WIZARD.md) generates only a non-secret, reviewable RouterOS plan; use it alongside the playbook rather than treating it as an unattended installer.
7. Use the dashboard’s setup plan generator or [manual update guide](docs/DEPLOYMENT.md) for later image updates.

The public repository publishes architecture-specific GHCR images from `main`.
For RouterOS, pin both the full commit/architecture tag and its OCI digest, for
example `owner/repo:sha-<40-character-commit>-arm64@sha256:<64-hex-digest>`.
The digest is the artifact identity; the commit tag is retained for source
revision checks. Never make a router follow the mutable `edge` tag automatically.

## Runtime configuration

Set values through a RouterOS container environment list. Never commit a
populated environment file.

| Variable | Required | Description |
| --- | --- | --- |
| `PUBLIC_ORIGIN` | Yes | Public HTTPS origin, for example `https://vpn.example.com` |
| `ROUTEROS_REST_URL` | Yes | RouterOS REST base URL ending in `/rest` |
| `ROUTEROS_CA_FILE` | Yes | CA file used to verify RouterOS REST, recommended `/config/routeros-ca.crt` |
| `ROUTEROS_INSECURE_TLS` | Yes | Must be `false`; startup rejects `true` so REST and Binary API always verify RouterOS TLS certificates |
| `LIVE_TRANSPORT` | No | `rest` (default), `binary`, or `auto`. The effective public transport remains authenticated SSE until the Binary API canary is accepted; `binary`/`auto` do not change RouterOS configuration. |
| `DATABASE_PATH` | Yes | Persistent SQLite path, recommended `/data/dashboard.sqlite` |
| `HISTORY_RETENTION_DAYS` | No | Keep sanitized dashboard audit and completed connection history for 30–3650 days; defaults to 365. It never deletes RouterOS configuration or active sessions. |
| `APP_PORT` | No | Dashboard listener; defaults to `8080` |
| `REDIRECT_PORT` | No | HTTP redirect listener; defaults to `8081` |
| `DROP_PRIVILEGES` | Yes | Keep `true` so the app drops to an unprivileged UID/GID |
| `RUN_UID`, `RUN_GID` | No | Runtime identity; both default to `65534` |
| `WEBHOOK_URL` | Optional | HTTPS endpoint without a query string for minimized, signed audit events (schema v2); disabled unless paired with `WEBHOOK_SIGNING_SECRET` |
| `WEBHOOK_SIGNING_SECRET` | Optional | At least 32 characters; used only to calculate `X-VPN-Dashboard-Signature` and never displayed or audited |
| `REDIS_STREAM_URL` | Optional | `redis://` or `rediss://` URL with the database selected in the path (for example `/0`); URL query parameters are rejected. When set, it also coordinates reviewed VPN-user mutations across app instances. The Redis ACL needs `vpn-dashboard.events` and `vpn-dashboard.review.*` key scopes plus the documented review coordination commands. |
| `REDIS_STREAM_KEY` | No | Bounded Redis stream name; defaults to `vpn-dashboard.events` |
| `REDIS_STREAM_MAXLEN` | No | Approximate stream retention bound from 100 to 1,000,000; defaults to `10000` |
| `TRUST_CLOUDFLARE` | Conditional | Enable only when every request reaches the app through a trusted Cloudflare origin proxy |
| `TRUSTED_PROXY_SOURCES` | Conditional | Private proxy addresses allowed to set forwarded client headers |
| `OVPN_PPP_PROFILE` | Yes for profile issuing | Existing RouterOS PPP profile for new OpenVPN users |
| `OVPN_SERVER_NAME` | Yes for profile issuing | Existing RouterOS OpenVPN server name |
| `OVPN_CA_NAME` | Yes for profile issuing | Existing RouterOS CA used to sign client certificates |
| `OVPN_HOST` | Yes for profile issuing | Public OpenVPN DNS name or IP written into device profiles |
| `OVPN_SERVER_IDENTITY` | No | Certificate identity verified by profiles; defaults to `OVPN_HOST` |
| `VPN_LAN_CIDR` | Yes for LAN/full-tunnel profiles | IPv4 LAN route included in generated profiles |
| `VPN_ROUTER_DNS` | Yes for RouterOS-DNS profiles | Router DNS server written into generated profiles |
| `DASHBOARD_NAME`, `ROUTER_DISPLAY_NAME` | No | Optional presentation labels; generic defaults are used |

The Binary API always verifies the router certificate and hostname and enforces
TLS 1.2 or newer. It rejects the legacy MD5 challenge login used by older
RouterOS releases; Binary API mode requires the documented RouterOS 7
one-step authentication. Setting `ROUTEROS_INSECURE_TLS=true` is rejected at
startup, so REST and Binary API connections cannot disable certificate checks.

The Binary API decoder also applies hard response bounds: 1 MiB per word,
4 MiB per sentence, 4,096 words per reply, 65,536 words across the command
response, 10,000 replies, and 16 MiB per command response. Request/reply tags
must match. A limit or protocol failure closes the connection so unread or
mismatched bytes cannot be reused as the next command's response. These parser
and connection guards are covered by `tests/test_routeros_binary.py`.

For multi-instance deployments, every writable instance targeting the same
RouterOS must share `REDIS_STREAM_URL`. Redis also stores hashed per-user
account-edit review revisions, a coordination-generation marker, and renewable
locks under
`vpn-dashboard.review.*`; the ACL needs `GET`, `SET`, `INCR`, `DEL`, `EVAL`,
and `PEXPIRE` scoped to that prefix, plus `INFO` to check the Redis process
run ID and the event-stream permissions documented in
[`docs/OPERATIONS.md`](docs/OPERATIONS.md). Reviewed direct, bulk, template,
and automated VPN-user mutations share locks and
invalidate older review receipts. A coordination gate also protects user
provisioning and cleanup from overlapping account edits. The app binds
coordination to the Redis server run ID; if Redis restarts while the app is
running, coordination fails closed until dashboard instances are restarted.
Observed revision regressions, missing coordination state, and Redis outages
fail closed. A privileged in-place rewrite of an unobserved revision while
Redis stays in the same process is not detectable; it is outside the supported
restore procedure. Stop dashboard writers before restoring Redis, then restart
all dashboard instances before accepting account changes. This invalidates
process-local sessions and review receipts. Without Redis, in-process locks and
revisions are suitable only for a single writable app process.

Read-only router status remains available without the `OVPN_*` settings. User
and profile actions fail closed until the OpenVPN topology is configured.

## Development

The runtime uses the Python standard library. To validate a checkout:

```powershell
python -m pip install pre-commit
python -m pre_commit install
python -m pre_commit run --all-files
python scripts/check-secrets.py
python -m compileall -q app.py automation.py cloudflare.py deploy_routeros_canary.py deployment.py favicon.py icons.py install_routeros.py qr.py routeros.py security.py store.py templates.py update_routeros_app.py
python -m unittest discover -s tests -v
```

For a local UI backed by the bundled mock RouterOS service:

```powershell
python tests/run_mock_app.py --port 18080
```

Then open `http://127.0.0.1:18080`. The mock never contacts a router or a
Cloudflare account.

## Release and deployment boundary

This public repository builds public images and a generic release manifest. It
has no RouterOS credentials, self-hosted runner, production environment, or
remote router-deployment workflow. Operators can use the explicit local update
procedure in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), or install the supported
router-local scheduler described in
[docs/ROUTER_LOCAL_AUTOMATION.md](docs/ROUTER_LOCAL_AUTOMATION.md). That
separation prevents a pull request or fork from directly modifying any router;
the router retains its own configuration, credentials, certificates, users, and
SQLite data.

See [docs/RELEASES.md](docs/RELEASES.md) for versioning and image tags,
[SECURITY.md](SECURITY.md) for reporting guidance, and
[CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

The planned public releases are tracked in [docs/ROADMAP.md](docs/ROADMAP.md).

## License and trademarks

Licensed under the [Apache License 2.0](LICENSE). MikroTik and RouterOS are
trademarks of MikroTikls SIA. This project is independent and is not affiliated
with, endorsed by, or sponsored by MikroTikls SIA.
