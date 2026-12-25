# Permission and process-exposure assessment

This follow-up to [#200](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/200)
separates application hardening from operator configuration and hardware recovery.
It is a bounded internal assessment, not an external certification. Raw runtime
observations and deployment configuration stay in private operator custody.

## RouterOS permission candidate

For the current default password-profile workflow, the documentation-derived
candidate is `read,write,api,rest-api,sensitive,ftp,test`:

| Policy family | Current application use |
| --- | --- |
| `api,rest-api` | REST authentication and command transport. This does not require enabling the separate TCP API service. |
| `read` | System, interface, OpenVPN, PPP and certificate metadata. |
| `write` | Portal-managed PPP account/session changes and optional reviewed backend setup. |
| `sensitive` | Reading the current PPP password for an explicitly requested ready-import download. |
| `ftp,test` | Exporting, reading and removing temporary public CA/server certificate files. |

The public certificate export/read path is used even when optional device
issuance is disabled. The former four-policy candidate omitted `api`, `ftp`
and `test`. These mappings follow the [REST API manual](https://manual.mikrotik.com/docs/developer-guides/rest-api/)
and its [RouterOS 7.25 documentation verification](https://manual.mikrotik.com/changelog/changelog-2026-09-28/).
They are not a measured minimum on every supported version.

There is no application requirement for management-user policy administration,
SSH, WinBox, WebFig, reboot, packet sniffing or RoMON. Prefer a separately managed
service identity, restrict its source addresses, and preserve a separate
administrator recovery path. The portal and installer must not create management
identities or broaden policies automatically. RouterOS groups have coarse
permissions; a matching group is not an ACL limited to the portal's PPP objects.
In particular, file and sensitive access extend beyond this application.

Validate allowed operations and denied capabilities on an isolated compatible
target before changing a production identity. Use fresh users/groups for each
policy combination: REST authentication can cache group permissions for up to
ten minutes, so toggling a previously authenticated group is weak negative-test
evidence. Optional certificate signing/revocation needs its own acceptance.

## Application hardening

The changes below shipped in v2.9.20. Source, exact-image CI and private target
acceptance are separate evidence; the target results are summarized below.

- **Process dumps:** On Linux, startup sets and reads back `PR_SET_DUMPABLE=0`
  before loading configuration secrets, and stops if that cannot be enforced.
  The existing entrypoint core-size limit remains. Other operating systems do
  not receive a Linux dumpability guarantee.
- **Request logging:** HTTP diagnostic spans use an allowlisted method and the
  matched route template. Concrete usernames/paths, query strings, headers and
  request bodies are excluded. Application and sanitized HTTP diagnostics may
  remain verbose; dependency DEBUG/TRACE events are capped independently of
  `RUST_LOG`. Dependency warning/error events remain available.
- **TLS startup errors:** A failed OpenSSL decryption emits a fixed error rather
  than copying raw OpenSSL diagnostics into container logs.
- **Code ownership:** The runtime executable, application directory and static
  assets are root-owned and non-writable by the application UID. The data volume
  remains writable. RouterOS initialization still needs the specially owned
  `/etc/hostname` file.
- **SQLite privacy:** Existing database and sidecar files are restricted to owner
  read/write on Unix; legacy file modes are not repaired by setting a new umask
  alone. File-descriptor checks reject symlinks/non-regular files rather than
  changing an arbitrary target. The configured parent directory is not chmodded.
  Storage must honor these permission changes; a failed guard stops startup.
  The guard uses SQLx's decoded filename. In-memory aliases and custom SQLite VFS
  settings are rejected to keep the protected file aligned with persistent storage.

The [Linux dumpability reference](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html)
describes the ordinary ptrace/proc boundary. The [core-dump reference](https://man7.org/linux/man-pages/man5/core.5.html)
explains why a zero core-size limit alone is insufficient with a piped crash
handler. The short-lived OpenSSL helper runs before the Rust process hardening;
its core-size limit and restrictive umask do not establish protection from every
host crash collector. Do not extend the portal-process guarantee to that helper,
privileged host inspection, kernel crashes or compromised administrators.

Current Fred dependency features do not enable raw frame network logging. The
dependency ceiling is defense in depth; it is not evidence that the previously
compiled Redis client leaked AUTH or session payloads.

## Private runtime review

A read-only assessment can record process UID/effective capabilities, seccomp,
core limits, executable/static ownership, data modes, command argument count,
secret-input presence, configured policy families and a bounded log scan. Emit
only categories/counts in public summaries. Never print environment values,
private keys, credentials, raw process memory or raw log records into issues,
build logs or Ruflo memory.

A zero match count for selected known secret literals in a finite log buffer
does not prove absence from every historical log, encoded form or host crash
artifact. Likewise, a current core-handler category is a point observation,
not an induced-crash or power-loss test. Production should not be crashed to
manufacture that evidence.

Prefer read-only mounted `ROUTEROS_PASSWORD_FILE` and `REDIS_URL_FILE` inputs.
They reduce environment exposure but retain plaintext in application memory and
in the trusted secret mount. The encrypted TLS path creates a mode-0600 tmpfs
key. Same-process compromise and privileged router/container/host access remain
trusted boundaries. Redundant startup configuration copies are dropped after
client/state initialization; environment inputs and required client/library
copies can remain. A non-dumpable process does not make secrets unreadable to
the application that must use them.

## Running image and closure limits

### Accepted v2.9.20 checkpoint

[PR #1149](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/pull/1149)
merged source `9bd0d25ae29d746dfe5ce3618fe152ab0de491ab`.
[Publisher 49310880676](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/49310880676)
passed source checks, isolated Redis, exact-image ARM64 startup smoke and inventory
gates. Registry bytes and the smoke receipt match its unsigned build record:

```text
manifest sha256:03b669897bfc0e6520e16eec977d645eb0b2a9389424bc10e1e3cea78c0c56c6
config   sha256:b502145688571a54f64fd12900c31a3dea021d17c6d13aa48c654f39f91f8b81
```

Authorized private target acceptance confirmed the dedicated seven-policy identity
with source restrictions, private file-secret inputs on a read-only mount,
private SQLite modes, non-writable application code and ordinary same-UID
process-environment denial. Canary owner/client access, user lifecycle,
password/profile synchronization, expiry across restart, background accounting
sampling/period APIs and History passed. A disposable ready-import client established a real tunnel, transferred
peer traffic, appeared in live status and was explicitly disconnected and removed.

Production passed direct/public TLS readiness, source-asset checks, the same
process/file protections and existing-client sign-in/current profile download.
Owner/client database records matched the stopped pre-cutover copy, whose main
SQLite bytes were independently compared. This preserves existing credentials;
it is not a new production-owner password-login test. The immediate stopped
rollback uses the verified file inputs. Historical stopped rollback definitions
retain inactive legacy environment configuration; those persisted credential
copies remain within the trusted RouterOS administrator boundary.

The bounded target log scan found no selected known credential literals. Its
finite buffer does not establish historical/encoded-secret absence. These checks
do not establish an exhaustive minimum policy, resource-level ACLs, induced-crash
protection, a new recovery soak or isolated restore/power-loss acceptance.

Registry manifest/config identity and tagged-source asset hashes remain useful
release checks. Root-owned code limits ordinary app-UID replacement, but does
not cryptographically attest every live lower layer or a privileged host.
RouterOS layer association/size listings are not such an attestation. Container
save/export can include sensitive settings and mutable data and is not public
security evidence. This trust boundary is retained explicitly.

Record source tests, image checks, deployed observations and operator changes as
separate results. The owner closed [#1049](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1049)
under a portal-only scope; full-router restore, power-loss recovery and portable
key escrow remain unverified. The owner closed [#1082](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1082)
after reporting successful iPhone and macOS use; device/client versions and
separate revoke/reconnect checks were not independently verified. Keep #200 open
for remaining security assurance, including current image scan findings.
