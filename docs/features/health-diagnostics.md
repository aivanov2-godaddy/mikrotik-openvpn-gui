# Health & Diagnostics

Open **Health** in the administrator workspace and select **Refresh checks**. Owners, operators and viewers can inspect these read-only checks. VPN clients cannot access this endpoint or view. Results are private, cached for 15 seconds per application instance, and cleared from the browser when its session changes.

Each component has a separate deadline (nine seconds for RouterOS, four seconds for the others), so one unavailable service does not hide the other results:

Filesystem and certificate work each hold a single worker permit until the underlying operation actually finishes. If a slow filesystem call outlives its response deadline, subsequent refreshes report it unavailable instead of starting more workers. Certificate reads accept only regular files of at most 256 KiB; Unix nonblocking opens reject FIFOs and devices before reading, while normal symlinks to regular certificate files remain supported.

| Component | What the check establishes | Limits |
| --- | --- | --- |
| RouterOS | A resource read using the existing HTTPS client succeeded with certificate and hostname verification. | Other REST permissions, writes, VPN reachability and certificate expiry are not tested. HTTP 401, 403, 429 and server errors have distinct guidance; a transport failure cannot distinguish TLS, DNS and network causes. |
| Session storage | The configured Redis service returned `PONG`; probe duration is shown. | This is not a persistence or restore test. Redis credentials and connection strings are never returned. |
| Database | SQLite responds and the applied migration versions, success flags and checksums match this build's embedded migrations. | This is not an integrity scan, write test or backup verification. Diagnostics do not run migrations or repairs. |
| Data filesystem | On Unix container hosts, the filesystem containing the main database reports free and total capacity. | Capacity is filesystem-wide, not a quota, write test or proof that an update will fit. In-memory databases, unsupported hosts and inconsistent capacity values report unknown. Low space means less than 64 MiB free or less than 5% of capacity. Nothing is deleted. |
| Portal certificate | The first certificate in `TLS_CERT_FILE` was parsed and its validity period checked. Expiry within 30 days produces a warning. | The private-key file is never opened. This does not revalidate the hostname, public trust, full chain, key matching or certificate actually served by an existing listener or proxy. If TLS terminates elsewhere, renewal must be checked there. |

Every result includes a plain-language next step. Responses contain fixed diagnostic text and limited numeric metadata, never raw errors, environment values, filesystem paths, credentials, certificate contents or private keys. Checks do not alter router settings, certificates, database content or container configuration.

## Recovery behavior

Transient RouterOS REST connection and server errors receive one delayed retry for idempotent reads, within the existing eight-second total read deadline. Authentication failures, rate limits, unexpected statuses and malformed responses stop immediately. The administrator Overview checks again every 15 seconds and offers **Diagnose connection** when a RouterOS read fails; that opens the Health checks with the relevant guidance. The private Redis pool already reconnects after a disconnected socket with bounded backoff.

Certificate renewal, service-account permissions, and storage cleanup require operator review. The portal does not change those settings or restart the router while checking health. `/healthz` reports only that the portal process is serving requests; `/readyz` also checks SQLite, Redis and RouterOS connectivity.

### Recover a refused RouterOS HTTPS listener

If the portal loads but reports RouterOS unavailable, use SSH or WinBox to check the static `www-ssl` entry. A router can show the service enabled while local TCP connections are refused. Test the configured port from the router with an unauthenticated request.

```routeros
/ip/service/print detail where name="www-ssl"
/tool/fetch url="https://127.0.0.1:8443/rest/system/resource" check-certificate=no output=none
```

HTTP 401 confirms the listener responded. This loopback test sends no credentials. Check the portal's verified, authenticated connection separately with `/readyz`.

For RouterOS 7.25.3 with an enabled `www-ssl` in the main VRF, [rest-listener-recovery.rsc](../../routeros/rest-listener-recovery.rsc) installs a local TCP probe and scheduler. Match both port settings to the service, verify loopback access, upload the file to the router and run `/import file-name=rest-listener-recovery.rsc`. Check that the probe reports `up`. Scheduler policy access lets the failure count and cooldown persist between executions in memory.

After two minutes of boot time, every 30 seconds the scheduler checks the probe. When down, it confirms an explicit connection refusal locally. Three consecutive refusals with zero active HTTPS management sessions trigger a warning and one disable/enable cycle of `www-ssl`. The cooldown is 30 minutes per boot. A healthy probe or a different error clears the streak. A deliberately disabled service stays disabled.

```routeros
/tool/netwatch/print detail where comment="OpenVPN portal REST listener recovery"
/system/scheduler/print proplist=name,run-count,next-run where name="portal-rest-recovery"
/log/print where message~"^Portal REST:"
```

To uninstall, remove the scheduler first and then its probe.

```routeros
/system/scheduler/remove [find where name="portal-rest-recovery"]
/tool/netwatch/remove [find where comment="OpenVPN portal REST listener recovery"]
```
