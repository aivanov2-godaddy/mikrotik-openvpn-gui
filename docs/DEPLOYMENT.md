# Updating a RouterOS installation

This repository publishes validated container images and a generic, public
release manifest. It never receives a router address, RouterOS credential,
production environment, or self-hosted management runner. The optional
automatic path is a static scheduler script that runs **on the router** and
stages only an approved immutable image on the isolated canary. It does not
promote production; a separate local controller requires fresh passing
acceptance evidence and exact live-image matches before promotion. A pull
request or fork has no direct network path to an operator's router.

Use the documented local procedure below after you have completed the
[first-time installation](INSTALLATION.md). Test on a canary router or an
isolated second container before replacing a production dashboard. For the
router-local automatic procedure and migration plan, see
[ROUTER_LOCAL_AUTOMATION.md](ROUTER_LOCAL_AUTOMATION.md).

## 1. Pick a release image

Use a full commit/architecture tag pinned to the exact OCI digest, matching
your architecture:

```text
ghcr.io/<owner>/mikrotik-openvpn-gui:sha-<40-character-commit>-arm64@sha256:<64-hex-digest>
ghcr.io/<owner>/mikrotik-openvpn-gui:sha-<40-character-commit>-amd64@sha256:<64-hex-digest>
```

`arm64` is the validated RouterOS target. `amd64` is intended for CHR/x86
evaluation and must be tested on the exact RouterOS version you operate. Do not
configure RouterOS to follow `edge`; it is mutable and cannot provide a reliable
rollback point. Keep the digest from the successful publish workflow and verify
it matches the GHCR manifest before installing. The `sha-<commit>` tag identifies
the source revision; the digest pins the image bytes.

If the package is public, RouterOS can pull it anonymously. If you publish your
own private fork, configure an expiring read-only package token through
`/container/config`; never add it to a repository, script, or exported
configuration.

## 2. Record the current image

In WinBox, open **Container**, select the dashboard container, and copy the
current `remote-image`. Keep it as the rollback value. Confirm the container
has a persistent `/data` mount and that `/config` contains only public trust
material such as the RouterOS REST CA certificate.

## 3. Update deliberately

Use WinBox **Container → Update** for the selected dashboard container, choose
the exact digest-pinned image reference, wait for extraction to complete, then
start the container. RouterOS `remote-image` is registry-relative when
`registry-url=https://ghcr.io`; remove only the leading `ghcr.io/` in that
field. Confirm on the target RouterOS version that it accepts and reads back
the `:tag@sha256:digest` form before relying on automated rollout. Do not modify
mounts, environment lists, virtual Ethernet, firewall rules, or the SQLite
directory as part of a routine application update.

Advanced operators can use the strict local client:

```powershell
$env:ROUTEROS_REST_URL = 'https://router.example.com/rest'
$env:ROUTEROS_DEPLOY_USERNAME = 'deployer'
$env:ROUTEROS_REST_CA_PEM = Get-Content -Raw '.\routeros-ca.crt'
# Set ROUTEROS_DEPLOY_PASSWORD from a local secret manager before continuing.
python scripts/deploy_routeros_release.py `
  --container-name vpn-dashboard `
  --image ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-<40-character-commit>-arm64@sha256:<64-hex-digest>
```

The client requires TLS certificate validation and a project-owned, architecture-
specific digest-pinned reference. Before any mutation, it verifies or resolves
the currently installed image to an exact rollback digest and rejects a supplied
rollback digest that differs. Supply credentials through your normal local
secret-management method, not on a command line saved to history. The CA
environment variable contains PEM certificate text, not a file path. Clear
the deployment environment variables after use. Review
`python scripts/deploy_routeros_release.py --help` before using it. It only
updates the named container and restores the exact previous image if its start
gate fails.

## 4. Validate

After the container reports `running`, verify from a trusted management path:

1. `https://<dashboard-origin>/readyz` returns `status: ready`.
2. The login page loads over HTTPS and RouterOS authentication succeeds.
3. A read-only router status view works with the configured CA.
4. An existing OpenVPN user can connect without profile changes.
5. The audit log records expected operator actions without secret values.

## 5. Roll back

If extraction, startup, health, or login fails, stop the new container, restore
the exact image tag recorded in step 2, start it, and validate again. Preserve
the persistent `/data` directory unless you have a tested database backup and a
documented migration plan. See [ROLLBACK.md](ROLLBACK.md) for the full checklist.

## Canary pattern

For a production estate, create a second container with its own VETH address,
external storage path, and test-only dashboard origin. Point it at a copy of
the production configuration only after redacting credentials. Run the target
image there and validate RouterOS REST TLS and a disposable VPN account. Use
the separate evidence-gated promotion procedure in
[ROUTER_LOCAL_AUTOMATION.md](ROUTER_LOCAL_AUTOMATION.md) before any production
change.

### Guarded single-router canary staging

**Staging, canary baseline recovery, and production promotion are temporarily disabled**, including
`--check-only` and apply. These modes fail
before any RouterOS write with `isolation_unverified`: the controller cannot yet
verify the canary's interface, storage, and referenced configuration against
production. [#1019](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1019)
tracks the missing isolation evidence. Readiness is tracked separately in
[#1017](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1017). Do not bypass the guard or interpret it
as a successful preflight.

For a limited, read-only view of potential isolation conflicts, an operator may
run `python -m scripts.inspect_routeros_isolation` with the existing
`ROUTEROS_INVENTORY_HOST`, `ROUTEROS_INVENTORY_USERNAME`, and
`ROUTEROS_INVENTORY_PASSWORD` supplied through the approved private runtime
environment. `ROUTEROS_INVENTORY_CA_FILE` and `ROUTEROS_INVENTORY_PORT` are
optional; the default Binary API TLS port is 8729. The diagnostic uses verified
TLS and read-only, narrow property projections. Its VETH snapshot includes the
configured container addresses, gateways, DHCP mode, current lease address and
MAC identity; it flags overlapping assigned subnet prefixes and same-object
projection drift. IPv6 Router Advertisement and SLAAC state is not observed,
so `ipv6_neighbor_discovery_unassessed` and `veth_addressing_unassessed` remain
true even when the static and DHCP properties parse successfully. It does not query environment
groups, keys or values and reports only fixed categories, never raw IDs, paths, or
credentials. Its per-operation socket timeout is not a total run deadline.
On failure, a fixed stage category identifies where collection stopped; it
does not identify the underlying cause or establish what the router returned.

It compares two bounded observations on RouterOS 7.25.2 and can flag lexical
path, layer and interface overlap, including with other visible containers.
A negative finding means only that no conflict was observed in those
projections. Missing fields, hidden records, direct mounts, path aliases,
duplicate protocol fields, service dependencies and changes between reads
remain unproven; environment groups, values, effective routes, full firewall
policy and target readiness are not examined. It does not establish target
isolation or backup safety, or authorize a release. The existing isolation and
backup guards remain in force for check-only and apply.

When staging is eventually enabled, its baseline checks carry the observed
canary and production record IDs through the prewrite check, deploy, readback,
and guarded rollback. A replacement with the same name and image is not
accepted as the original record. These checks do not prove storage or network
isolation, rule out ID reuse, or provide an atomic transaction: configuration
can still change after a check or change and revert between observations.
Staging disables the generic deployer's internal automatic rollback and performs
its own target and production readback before attempting rollback. Diagnostic
flags such as `production_unchanged_verified` and `canary_prior_state_verified`
cover the identity, image, lifecycle and readiness signals actually compared;
they do not establish that the full RouterOS configuration remained unchanged.
If staging fails while the prior image is stopped, the controller does not
blindly restart it; it reports recovery as unverified for operator review.

When a reviewed isolation proof is implemented, staging must also require
healthy, ready baselines, an exact pinned rollback image, trusted backup evidence,
and candidate readiness. An unchanged container ID, image, and health signal
alone do not prove isolation or exclude configuration races.

The generic `deploy_routeros_release.py` CLI also refuses write operations for
`vpn-dashboard-canary` and `vpn-dashboard-production`; its read-only
`--current-image` remains available. This is an operator safeguard for these
exact names, not an authorization boundary: renamed containers, direct API
access, and internal callers can bypass it. Promotion retains separate acceptance and rollback gates, but its isolation
dependencies are also unverified. RouterOS scripts and direct API access are
not blocked by these local controller gates.

**Do not run** `scripts/routeros/backup-before-update.rsc.example` while
[#1049](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1049)
remains unresolved. The former executable body stored a backup password in
router script source that a read-capable identity may inspect and deleted files
before replacement. That body has been removed from the repository example;
the file now contains only an immediate error. This edit does not alter any
copy already installed on RouterOS. Inspect existing copies separately and do
not run them based on the repository guard. A RouterOS configuration backup
does not include dashboard volume or SQLite data.

The legacy v1 receipt verifier is retained only for read-only inspection and
checks declared metadata and file size; it does not prove encryption or
successful restore and cannot authorize staging or recovery. Even if the
separate isolation gate is resolved, once earlier baseline checks pass, both
controllers currently fail closed with `backup_verification_unavailable` in
check-only and apply modes.
A trusted backup producer and verifier, artifact verification, recoverable key
custody and restore proof remain to be designed and reviewed under #1049; no
replacement receipt format or backup authorization is implemented here. These
are local controller safeguards, not an authorization boundary against Python
callers that replace functions or directly invoke RouterOS APIs.

When a trusted verifier is implemented, canary staging invokes it again at the
first-write boundary, before the final isolation and managed-target read-back.
The target and isolation checks then run immediately before the first
RouterOS mutation. A verification failure blocks the write; this second check
does not replace exact-byte verification, recoverable key custody, or restore
proof.

Keep canary recovery and staging blocked until a reviewed trusted verifier and
safe backup procedure are implemented, the fresh exact-baseline backup evidence
is established, and the other documented identity, readiness, and drift gates
pass. A receipt alone cannot remove the backup verification hard gate. Separately preserve
and verify the application data backup and recovery evidence. Do not waive the
backup or rollback requirements because the example is withheld.

Configure local secret-manager values for `ROUTEROS_REST_URL`,
`ROUTEROS_DEPLOY_USERNAME`, `ROUTEROS_DEPLOY_PASSWORD`,
`ROUTEROS_CANARY_READY_URL`, and `ROUTEROS_PRODUCTION_READY_URL`. The REST
identity used for staging must be authorized for container lifecycle updates;
the future trusted verifier's access requirements remain to be established. Supply `ROUTEROS_REST_CA_PEM` and
`ROUTEROS_READY_CA_PEM` as PEM text when the local trust store does not already
trust the relevant certificates. Readiness probes do not use proxy settings
from the environment or host OS; their specified endpoints must be directly
reachable from the controller. This does not establish which container answered.
Readiness URLs must end in `/readyz`; plain
HTTP is allowed only for RFC1918 IPv4 on port 8080. Once both isolation and
trusted-backup gates are resolved by reviewed implementations, check the gates
without changing RouterOS first:

Canary and production readiness endpoints must have different normalized host
and port pairs; identical pairs are rejected, including equivalent host spelling
and the default HTTPS port. Different endpoints are not proof of distinct target
containers: aliases, proxy mappings, interception and routing remain subject to
the target-bound readiness work in #1017.

```powershell
python -m scripts.stage_routeros_canary --image ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-<40-character-commit>-arm64@sha256:<64-hex-digest> --check-only
```

Only after that exits successfully, run the same command without `--check-only`
to stage the candidate. A preflight failure makes zero RouterOS writes. Do not
use this controller to repair an unhealthy canary: restore and verify a known
healthy rollback baseline first.

### Recovering an unhealthy or stopped canary baseline

The isolation gate currently blocks both recovery modes. If that gate is
resolved, the independent trusted-backup hard gate also blocks them until a
reviewed verifier is implemented.

`scripts.recover_routeros_canary_baseline` is a separate, fixed-target recovery
controller for an unhealthy or stopped canary. It never invokes the general deployer's
automatic rollback, because that rollback could restore the known-unhealthy
canary image. Its required mode is either `--check-only` or `--apply`; there is
no implicit write mode. After the current hard gates are resolved, check-only
must verify that the healthy production container and its readiness endpoint
match the immutable ARM64 candidate, compare RouterOS runtime config and
ordered layer identities with GHCR, verify trusted backup evidence for the
existing canary, and repeat critical reads immediately before a possible
write. Current check-only cannot complete those gates and does not change
RouterOS.

The check-only mode uses the existing read-only inventory identity for both
its REST reads and Binary API reads. Set `ROUTEROS_INVENTORY_USERNAME` and
`ROUTEROS_INVENTORY_HOST`; provide `ROUTEROS_INVENTORY_PASSWORD` in the
process environment or enter it once at the masked prompt. Check-only does not
read or prompt for `ROUTEROS_DEPLOY_USERNAME` or
`ROUTEROS_DEPLOY_PASSWORD`. The inventory identity must have read-only
RouterOS access to the required container, file, and clock views.

Once the hard gates are resolved by reviewed implementations, apply must repeat
those preconditions and target only the fixed canary container. If the canary is already stopped, it leaves it stopped until the
candidate is set; otherwise, it stops the canary first. It then sets the image
to the exact production candidate digest, updates it, and starts it. It requires
RouterOS to report an explicitly good healthcheck from both REST and the Binary API, verifies the
canary `/readyz` revision, and confirms production stayed unchanged. Production
is never a write target. A post-write failure returns
`result=recovery_unverified`; it does not roll back to the unhealthy image.
Stop and investigate before retrying. After a future successful recovery, a
reviewed producer and trusted verifier must establish fresh backup evidence for
the now-healthy canary before running the normal stage controller. A legacy
receipt alone is insufficient.

Recovery is refused unless REST and Binary API agree before the first write on
one of two baselines: both classify the canary as unhealthy and both report a
failed healthcheck, or both classify it as stopped and both report only an
unavailable healthcheck. Mixed lifecycle states, other stopped healthcheck
categories, and unknown or healthy baselines are rejected. The eligible state
is checked again immediately before the write to catch a concurrent recovery
or operator change.

This recovery does not diagnose or override a RouterOS healthcheck command, and
it does not satisfy candidate soak, rollback rehearsal, security review, or
production promotion gates by itself. Do not use `--apply` until the selected
published digest is the current healthy production image, the canary recovery
is within the approved maintenance window, and the acceptance owner has
reviewed the preflight report. Apply requires separate existing deployment
REST and read-only inventory identities plus the two private readiness
endpoints, configured using the `ROUTEROS_*` environment variables documented
above; the REST and Binary API endpoints must identify the same router. Never
put passwords or private endpoints in a command line, report, issue, or
repository file.

Example check-only invocation:

```powershell
python -m scripts.recover_routeros_canary_baseline --image ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-<40-character-commit>-arm64@sha256:<64-hex-digest> --check-only
```

Only after reviewing the successful check-only result and confirming the
preconditions above, use the same command with `--apply` instead of
`--check-only`. The failure diagnostic uses schema
`mikrotik-canary-baseline-recovery-diagnostic-v1` and contains only allowlisted
phase/code values (including `canary_baseline_not_recoverable`) plus write and
production-verification state.

Failures exit with code 2 and write one allowlisted JSON diagnostic to stderr
using schema `mikrotik-canary-stage-diagnostic-v1`. Its `phase` and `code`
identify safe failure categories such as `canary_unhealthy`,
`canary_readiness_failed`, `backup_verification_unavailable`, `prewrite_state_drift`,
`candidate_readiness_failed`, and `rollback_unverified`. The payload also
reports whether RouterOS writes may have started, whether rollback was
attempted, whether the exact prior canary state and unchanged production were
verified, and whether manual recovery is required. It deliberately omits raw
exception text, RouterOS responses, URLs, identifiers, image references, and
paths.

`result=preflight_blocked` with
`router_writes_may_have_started=false` means this controller did not enter its
mutation phase. `result=stage_failed_prior_state_verified` is emitted only after
read-back confirms the prior canary image/readiness and unchanged production;
review the failure before retrying. `result=recovery_unverified` means one or
more post-write invariants could not be verified. Do not retry staging or
promote production until an operator completes read-back and recovery.
An `unclassified_stage_failure` also means RouterOS writes may have started;
check the router before any retry.

The offline `deploy_routeros_canary.py` helper writes a reviewable RouterOS
configuration plan only to the required `--output` file; stdout contains only a
generic completion message. The plan includes router addresses, object names,
and storage paths, so protect the file as operationally sensitive. The helper
has no network or apply mode. It requires both the full source commit and the
published ARM64 image digest (`--image-digest sha256:<64 lowercase hex>`), and
renders the architecture-specific `sha-<commit>-arm64@sha256:<digest>` reference.
It fails closed when the digest is missing or malformed; a commit tag by itself
does not pin image bytes. Obtain the digest from the successful publish workflow
or the verified release record, and confirm RouterOS accepts and reads back the
digest-pinned form before using a generated plan:

```powershell
python deploy_routeros_canary.py --help
```

Never expose RouterOS REST or the container port directly to the public
internet. Put the dashboard behind an HTTPS reverse proxy as described in
[EXPOSURE.md](EXPOSURE.md).

## Router-local automatic path

Use the RouterOS scheduler only to stage a canary candidate after its canary
and rollback behavior has been tested. It may poll a public release manifest,
but it must not change production. After fresh acceptance evidence is complete,
the separate local promotion controller may promote only a complete,
architecture-qualified `sha-<40-character-commit>-<architecture>` image
reference pinned with `@sha256:<64-hex-digest>` from this package. It must
never follow `edge`, `latest`, a branch, an unsigned command, or an arbitrary
registry URL. The existing canary must first be normalized to its verified
digest-pinned reference; the updater fails closed without changing a container
when its rollback baseline is tag-only.

The controller preserves the production container's root directory, mounts,
environment list, VETH, RouterOS configuration, and `/data` SQLite database.
It validates canary first, promotes the exact same image to production, and
records the previous image locally for rollback. See the full state boundary,
promotion protocol, and private-to-public migration checklist in
[ROUTER_LOCAL_AUTOMATION.md](ROUTER_LOCAL_AUTOMATION.md).
