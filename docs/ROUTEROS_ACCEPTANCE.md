# RouterOS canary acceptance test

**Current deployment and acceptance status — 2026-12-03 04:20 UTC.** The
published PR #1068 ARM64 image is
`sha256:8eee4888d5834be2a52244b017aed6756ad8c8ee973a2d01f16ff9b92b7c7590`.
At 03:36 UTC, the private canary readback reported its configured digest and
image-id matched and its container healthy; overall phase verification was
false. Strict-TLS direct-origin health/readiness point probes returned HTTP 200
for canary and production at 03:37 UTC. The probe did not cover Cloudflare edge,
manifest/layer verification, sustained operation, or user acceptance.

Production is still on PR #1057 digest
`sha256:35674fb042835e50ed19016602ea4b85b380b36626565cd853e8aa80bd1ae6f3`.
Its authenticated dashboard's latest read-only check refresh failed six checks
and marked previous results stale when the dashboard session expired. This is
not enough to identify an origin outage, and it does not clear production's
running-image-proof gap. The #1066–#1068 Add/Delete workflow has not been
verified in production. Issues #1064, #1065, and #200 remain open; no production
promotion or completed acceptance is claimed. See the [detailed December 3
checkpoint](PRODUCTION_ACCEPTANCE_2026-12-03.md). The dated checkpoints below are
historical evidence.

**Fresh WinBox read-only checkpoint — 2026-12-02 03:39 UTC.** A point command showed production healthy, canary stopped, and Redis running. Production and canary root-directory values were distinct; this does not prove all storage, network, identity-binding, or race requirements in #1019. The canary remains stopped. The latest unauthenticated public health/readiness GETs at 03:05 UTC returned HTTP 302 to Cloudflare Access, not an app health result. No RouterOS setting changed. Neither the published candidate nor a running image digest is verified on RouterOS; Add User remains untested in production.

**Current authenticated external checkpoint — 2026-12-01 22:29 UTC.** Through Cloudflare Access, read-only external GETs returned HTTP 200 from /healthz and /readyz; readiness was ready at revision 8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7. The dashboard returned its RouterOS sign-in page. This verifies the current dashboard path and origin TLS handshake for this sample, not the RouterOS runtime digest or Add User behavior. The revision predates published Add User candidate source 945dded773c572e10b0810b2eb718d26f1aa8f0a (ARM64 digest sha256:88b7f7e03ee78bc613b899e336c8e8e9a1f25f0d7cb8cc7b4a859a8fa6e62ab8). The candidate is not staged or accepted. Canary isolation/readiness, trusted backup, security review, client acceptance, rollback and production running-digest checks remain incomplete. The supplied NPM host list did not include vpn.wanted.sx, and no NPM change was made. No RouterOS credential was submitted, no user was created and no RouterOS state was changed.

**Latest published candidate — 2026-12-01 18:44 UTC.** PR #1042 merged as `31c4a59daf2e261392da621e516efe9165687d53`; required PR checks, post-merge CI #46715185123, CodeQL #46715185786, and publisher #46715185385 passed. The stable release manifest and an independent read-only GHCR query agree on ARM64 digest `sha256:1d11620667bf4c6b07872570be2cc2925e50091c1caea0f677a18e085d4fc1da` and AMD64 digest `sha256:551d6dfad386fedae77e632883247685fdac7a46aac4c48187e168ed7967aae9`. This is publication evidence only. A read-only RouterOS point view during this work showed production healthy and canary stopped; it did not verify running image identities or application readiness. The existing isolation, trusted backup/recovery, target-bound readiness, security review, canary acceptance, soak and rollback requirements remain in force. No image was staged and no production deployment is claimed.

**Previous published candidate — 2026-12-01.** PR #1035 merged as `fe322fff22f3600553518b0ac0b1bd75e860d8c1`; post-merge CI #46686923961, CodeQL #46686923429, and publisher #46686923941 passed. The stable manifest and independent GHCR resolution agree on ARM64 digest `sha256:231ac0a96b60d31589271728ddab6b48d6332ca5cdfc417b790b5a5bd1d64b96`; its ARM64 SBOM lists Alpine `libcrypto3` and `libssl3` `3.5.9-r2`. The read-only isolation diagnostic is repository tooling and does not prove isolation or authorize writes. Publication does not establish staging, canary acceptance, a running digest, or production deployment. Isolation, trusted backup, target-bound readiness, security and acceptance gates remain open.

**Previous published candidate — 2026-12-01.** PR #1034 published ARM64 digest `sha256:9e570a73301955bde61ea620672b97d83332826d0aa6be1b966ce84d0ae1b831`; see [RELEASES.md](RELEASES.md) for publication and security evidence. Publication does not establish staging, canary acceptance, a running digest, production deployment, or an independent security review.

**Previous published candidate — 2026-12-01.** PR #1030 merged as `13949acb135d541b5e499ba966d703147256b76c` after required checks passed. Publisher #46652485690, main CI #46652484684 and Push on main #46652484609 succeeded. The stable manifest and independent GHCR resolution agree on ARM64 digest `sha256:f885f18bee55813242982dcb944a79ce893dcd2eb3cff2bf66777b2a092cb9df`. This is publication evidence only: staging, canary acceptance, running-digest verification, and production deployment are unverified. The original production user-creation failure remains unexplained. Isolation, trusted backup, target-bound readiness, security and acceptance gates remain open.

**Earlier published candidate — 2026-12-01 11:26 UTC.** PR #1024's published ARM64 digest is `sha256:5a5c7e89b24e0c41e1d6bb1f3f12f28f3b8b977d790dac944071ff15f4d42dd3`; publisher #46630867148 succeeded, and the stable manifest and independent registry resolver agree. This is publication evidence only. Staging, target-bound canary acceptance, running-digest verification, and production deployment are unverified. The managed-release isolation gate and the backup, recovery, security-review, and readiness requirements remain in force. PR #1026 subsequently merged as `55382bfa931ca463df51fbc179ce88f041158ba2`; it disables ambient proxies for acceptance collector probes without proving target identity and is not part of this image.


**Later read-only checkpoint — 2026-12-01.** A partial recovery snapshot matched production runtime config and layers to the older PR #788 OCI manifest `sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c`; its configured reference remained tag-only. REST and Binary API agreed on the stopped/unavailable canary baseline and healthy production at that snapshot. Router-local direct production health and readiness returned HTTP 200; readiness matched the full PR #788 revision. A separate certificate-verified production-origin proxy point check also returned healthy and ready. These are point checks, not candidate-bound canary acceptance, a soak, or an authenticated Cloudflare edge-to-origin handshake. The expected encrypted backup receipt was missing or ambiguous to the inventory identity, whose exhaustive visibility was not established. A fresh full recovery `--check-only` was not performed. Issues #785, #927, #1009, #200, #1016, #1017, and epic #205 remain open. No RouterOS configuration, account, container, password, or deployment changed during these checks.

**Correction and later readback — 2026-12-01 07:14 UTC.** Earlier checkpoint text incorrectly attributed the configured production image to PR #1000. The retained 04:47 UTC Binary API report instead recorded PR #788 revision `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7`. Fresh TLS-verified read-only REST at 07:14:00 UTC and Binary API at 07:14:54 UTC each reported production running with that configured tag-only revision and the canary stopped on the PR #894 pinned image. REST classified the production healthcheck as good and the canary healthcheck as unavailable. These bounded snapshots did not verify either running OCI digest; they do not establish full acceptance parity or a successful canary. The exact production revision at the separate 05:35 read cannot be independently established from a retained snapshot. No RouterOS writes occurred during these two later reads.

Use this procedure after public CI has passed, before promoting a new immutable
image from canary to production, and again after promotion. It is a repeatable,
redacted hardware-in-the-loop check; it complements the repository's automated
tests.

The procedure is deliberately read-only except for the disposable canary
container and a disposable VPN profile. Do not paste router exports, passwords,
private keys, certificates, profile archives, public IP addresses, private
hostnames, or private origin URLs into an issue, pull request, or test result.
The acceptance tools use narrow checked-in HTTPS host allowlists;
do not repeat origin values in reports.

## Scope and prerequisites

Compatibility claims are evidence-scoped. CI image build/runtime smoke does not
prove RouterOS compatibility. At the 2026-12-01 11:26 UTC checkpoint,
PR #1024 (`377ed844b8ae63ffe3b2b8583280613697ca2c5f`) was the latest verified
published application image source. Its ARM64 manifest is
`sha256:5a5c7e89b24e0c41e1d6bb1f3f12f28f3b8b977d790dac944071ff15f4d42dd3`.
Publisher run #46630867148 passed. That registry evidence does not prove
RouterOS acceptance or that the candidate is running on RouterOS. See
[`RELEASES.md`](RELEASES.md) for immutable tags and digests.

## Previous read-only runtime and acceptance checkpoint — 2026-12-01 05:35–05:47 UTC

A TLS-verified read-only RouterOS Binary API snapshot at 05:35:29 UTC found production running with a good healthcheck and a tag-only configured image; its exact configured revision at that earlier timestamp cannot be independently established from a retained snapshot. The canary was stopped on the older PR #894 pinned digest `sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581` with healthcheck unavailable. The count-only active VPN session read returned zero. Neither running OCI digest was verified; PR #1003 is not configured on either container.

A separate 05:44 UTC read-only runtime-to-GHCR reconciliation still did not verify production's running digest. The TLS-verified REST reader returned sanitized `URLError`, so REST/Binary parity, encrypted-backup receipt validation, and a fresh recovery `--check-only` preflight were not completed. The last direct private production readiness probes from this collector, around 04:57 UTC, returned no HTTP status. Application readiness therefore remains unverified.

PR #1007 supports only a paired stopped/unavailable or unhealthy/failed recovery baseline and repeats the check before any write. That code path is not a successful live preflight. Recovery still requires matching REST/Binary state, healthy production identity and readiness, an exact immutable candidate, and a current valid encrypted backup receipt. Normal staging requires a new backup after recovery. No RouterOS write, image stage, restart, rollback, account or password change, or production deployment occurred. Issue #927 remains open.


## Previous check-only recovery preflight — 2026-12-01 01:38–02:08 UTC

A TLS-verified read-only snapshot reported the canary's normalized healthy
value as false, but its healthcheck category was unavailable. Production was
healthy with a `good` healthcheck category; neither running OCI digest was
verified. Production remains configured by a revision tag without a digest.
The configured production revision `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7`
resolves in GHCR to
`sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c`,
which is not running-digest evidence. The check-only recovery controller at
02:00 UTC stopped at `baseline / canary_not_explicitly_unhealthy`; it confirmed
that no RouterOS write could have started. Fresh direct private `/healthz` and
`/readyz` probes from the collector host again returned `URLError`. A bounded
container-log query matched zero records and did not retain raw lines. No image
was staged, and production was not changed. The PR #1003 image remains unverified on
RouterOS. Keep deployment gates closed until the existing acceptance criteria
pass; these point reads do not identify the healthcheck fault or establish
canary acceptance.

A paired read-only REST and Binary API classification at 02:08 UTC found the canary stopped, with healthcheck status unavailable in both views. Production was running with a good healthcheck in both. The check-only recovery block therefore reflects a stopped canary, not an explicit unhealthy healthcheck signal. The cause of the stop remains unknown; no RouterOS settings were changed.

## Recovery controller update — 2026-12-01 03:09 UTC

PR #1007 merged as `aeced8293534074b652dfcdc4609eac2ad3d4074` after all required
PR checks passed. The baseline recovery controller now accepts a stopped
canary only when REST and Binary API both report `stopped` and an unavailable
healthcheck, and it repeats that test before any write. Unhealthy recovery
still requires both APIs to report unhealthy with a failed healthcheck. The
controller remains fixed to canary and retains its exact candidate digest,
production health/readiness and identity, encrypted backup, drift, and
post-write verification gates. No RouterOS change or image publication
occurred in this merge. Post-merge CodeQL #46566482873 passed; main CI
#46566483471 was still running when recorded. The paired state above was historical at this merge; a later 05:35 UTC read is recorded at the top of this document. It still does not establish a successful recovery preflight, staging, or deployment. Issue #927 remains open; this code merge does not pass canary
acceptance or authorize production promotion by itself.

## REST response-shape note

A live TLS-verified read found `/rest/system/resource` returned one JSON object,
while the container and active-session endpoints returned table rows. The
acceptance reader normalizes a singleton object only for the fixed
`system/resource` path. Container, layer, and session endpoints remain
array-only; any other unexpected response shape fails closed. The collector
retains only its normalized aggregate snapshot, not raw RouterOS response data.

## Latest updater inventory and private source review — 2026-11-14 08:45 UTC

A TLS-verified read-only Binary API inventory collected five script sources and three scheduler entries. Two enabled direct name bindings resolve to one listed source; one disabled script-ID candidate resolves to another; no scheduler target was opaque. A private source export verified each source fingerprint and scheduler classification against the fresh redacted inventory; those fingerprints and classifications were unchanged from 06:34 UTC. No execution-history counters were requested.

An offline comparison with the reviewed repository template found no exact source match and found the reviewed canary restore-verification function/call site missing from all five sources. A bounded local structural review found container-update and file-cleanup behavior. The template comparator reported no additional credential, private-key, destructive-operation, or fetch/download marker counts relative to its reference; this lexical comparison does not establish that the scripts are safe or contain no secrets. The raw source, hashes, names, and scheduler event text remain in the private operator-controlled record and are intentionally omitted here.

No updater was executed during this read. Keep the installed updater out of use until the source/binding review and a reviewed canary restore path are complete. This collection did not refresh container health, running image identity, VPN sessions, or production readiness; see the latest runtime checkpoint in `ROADMAP.md`. No RouterOS setting, account, password, scheduler, container, or production state changed. This is source-inventory evidence, not canary acceptance or deployment evidence.

## Earlier RouterOS runtime identity and readiness read — 2026-11-14 10:08–10:10 UTC

At 10:08:52 UTC, a TLS-verified read-only REST/OCI reconciliation matched the
RouterOS running-layer identities for both dashboard containers to GHCR
manifests. The canary remains on the older PR #894 image and RouterOS reports
its lifecycle unhealthy. The verified image healthcheck profile is the legacy
shell/timeout/wget readiness probe. Production's running manifest identity is
verified and RouterOS reports it healthy with a good healthcheck, but its
configured image reference is tag-only. Neither container is running PR #981.
The count-only active OpenVPN read returned zero and retained no identifiers.

At that checkpoint, the latest published candidate was PR #981, source
47dc999e84a33540451ad85e1e217c7c2a89cd03, ARM64 digest
sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b.
Its current registry image-config profile is exec-form wget, but RouterOS
behavior for this candidate is not established.

At 10:10:37 UTC, direct private /healthz and /readyz probes for the canary
returned HTTP 200 and ready at the old PR #894 revision. Equivalent direct
production probes from this collection host returned no HTTP status; app
readiness from this host remains unverified. These are point observations, not
a soak, rollback rehearsal, candidate acceptance, or production deployment.
They do not identify the failing healthcheck process or prove a root cause.

PR #981 remains unstaged. Keep the guarded staging check closed until the
documented canary backup, rollback, production-unchanged, and review safeguards
can be met. Issues #927, #200, and epic #205 remain open. No RouterOS state,
account, password, scheduler, container, or production setting changed.
Multi-tenancy remains excluded.

## Previous RouterOS point-read — 2026-11-14 09:09–09:29 UTC

At 09:09:31 UTC, a TLS-verified read-only REST classification reported the
canary healthcheck as `failed` / `segmentation_fault`. No container-specific
override was present, and the default healthcheck matched the reviewed legacy
readiness-check shape. The classification does not identify the faulting
process.

At 09:11:46 UTC, direct private GETs returned HTTP 200 for `/healthz` and
`/readyz`; readiness was `ready` at the old PR #894 revision. A 09:12:12 UTC
Binary API snapshot found the canary configured with its old PR #894
digest-pinned image and lifecycle `unhealthy`; production remained configured
with a tag-only image reference and lifecycle `running`. That snapshot did not
verify running digests.

A later paired TLS-verified Binary API/REST point snapshot at 09:22:14 UTC had
matching normalized results and reconciled both running layer identities
against GHCR manifests in memory. It verified the canary running digest as
`sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581` and
the production running digest as
`sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c`.
The canary remains unhealthy, with `failed`, `resource_unavailable`,
`segmentation_fault`, and `timeout` healthcheck categories. Production remains
healthy with a `good` healthcheck category, but its configured reference is
still tag-only. Neither runtime is the latest published PR #981 candidate.

A count-only session read in this snapshot returned zero active OpenVPN
sessions; it retained no identifiers.

These are point observations only. They are not a soak, healthy canary rollback
baseline, candidate acceptance, or production deployment. The unhealthy
canary blocks the guarded staging procedure. No RouterOS setting, account,
password, container, scheduler, updater, or production state changed. Issues
#927, #200, and epic #205 remain open; client-bound, recovery, security-review,
and owner-risk acceptance remain outstanding.

A separate count-only `/ppp/active` read at 09:18:28 UTC also returned zero
active OpenVPN sessions and retained no session identifiers. Client-dependent
acceptance remains deferred until a disposable test session is active.

A bounded TLS-verified REST log query filtered to container topics at
09:25:36 UTC returned zero records. The classifier retained no raw log text;
this negative point read does not identify the fault or establish that no
healthcheck failure occurred.

At 09:29:03 UTC, separate bounded direct private production `/healthz` and
`/readyz` GETs from this collection host returned status `0`, so application
readiness is unverified from this host. RouterOS's separate point snapshot
still classified production lifecycle as healthy with a `good` healthcheck.
That lifecycle/healthcheck result does not establish application readiness or
a usable rollback baseline.

## Previous container read-only checkpoint — 2026-11-14 04:03–04:12 UTC

At the start of this refresh, `main` was `40fa6b1138e7aefe9a3f38caf447fccd3fc2a87b`;
post-merge CI #43552790940 and CodeQL #43552790800 passed. PR #981 remains the
latest published immutable candidate. The canary is still configured to its
older PR #894 digest-pinned image, and production remains tag-configured. Neither
running OCI digest is verified.

At 04:03 UTC, direct private `/healthz` and `/readyz` GETs returned HTTP 200;
readiness was `ready` at the configured PR #894 revision. A separate TLS-verified
healthcheck classification included failed, resource unavailable, segmentation
fault, and timeout categories. The default healthcheck matched the previously
reviewed shape and there was no per-container override. At 04:12:26 UTC, the
patched read-only REST acceptance reader successfully collected a normalized
point snapshot: canary unhealthy, production healthy with a good healthcheck
category, zero active VPN sessions, and neither running digest verified. These
observations are not a soak or candidate acceptance.

The canary health fault and unhealthy rollback baseline still block staging.
Issue #200 also lacks the independent candidate-bound ASVS review, owner risk
decision, and live-client evidence. No RouterOS setting, account, container,
scheduler, updater, or production state changed. No staging, restart, rollback,
promotion, or deployment occurred.

## Historical checkpoint — PR #979 and RouterOS reads 2026-11-14 00:28–00:31 UTC

PR #979 merged to main as 5722684bbb4bbd193939e47a3a9c5a048e6446e8.
Main CI #43533141667 and CodeQL #43533139364 passed on this exact SHA. PR
#979 did not publish an image. PR #971 remains the latest published candidate;
publication is not RouterOS acceptance.

At 00:28:16 UTC, a TLS-verified, read-only Binary API point read reconciled
both running OCI manifest identities in memory. Neither matched PR #971. The
canary remained unhealthy with failed, resource_unavailable,
segmentation_fault, and timeout categories. Its configured image reference
remained digest-pinned but did not match the candidate. Production was running
with a good healthcheck category and a tag-only configured image reference. A
count-only active VPN session query returned zero and retained no session
identifiers. This is a point observation, not a soak.

At 00:30:42 UTC, TLS-verified RouterOS REST reads discovered the canary's
private VETH address in memory and bounded direct private GETs returned HTTP
200 for /healthz and /readyz. Readiness was ready at the old PR #894 revision.
These point observations confirm the app responds while RouterOS reports a
failed healthcheck; they do not identify the failing executable or root cause.

A separate read-only check-only staging preflight returned
preflight_blocked / baseline / canary_unhealthy with
router_writes_may_have_started=false. No candidate was staged and no rollback
was attempted. No RouterOS setting, account, container, scheduler, updater, or
production state changed. There was no restart, rollback, promotion, or
deployment. Issue #927 remains open and the unhealthy baseline blocks staging.
Issue #200 still lacks independent scoped assessment, candidate-bound
live-client evidence, deployed recovery/soak, and the separate owner decision.
Production remains undeployed.

## Previous checkpoint — PR #978 and RouterOS reads 2026-11-13 23:50–23:52 UTC

PR #978 merged to `main` at 23:09:29 UTC as
`57494848e073d3dd7d0e8fced19bb122056b367d`. Main CI #43524964321 and CodeQL
#43524964761 passed on this exact SHA. PR #978 did not publish an image. PR
#971 remains the latest published candidate; publication is not RouterOS
acceptance.

At 23:50:31 UTC, a TLS-verified, read-only Binary API point read reconciled
both running OCI manifest identities in memory. Neither matched PR #971. The
canary remained unhealthy with healthcheck categories failed,
resource_unavailable, segmentation_fault, and timeout. Its configured image
reference remained digest-pinned but did not match the candidate. Production
was running with a good healthcheck category and a tag-only configured image
reference. A count-only active VPN session query returned zero and retained no
session identifiers. This is a point observation, not a soak.

At 23:52:04 UTC, TLS-verified RouterOS REST reads discovered the canary's
private VETH address in memory and bounded direct private GETs returned HTTP
200 for `/healthz` and `/readyz`. Readiness was `ready` at the old PR #894
revision. These close point observations confirm the app responds while
RouterOS reports a failed healthcheck; they do not identify the failing
executable or root cause.

No RouterOS setting, account, container, scheduler, updater, or production
state changed. There was no candidate staging, restart, rollback, promotion, or
deployment. Issue #927 remains open and canary acceptance is blocked by the
unhealthy baseline. Issue #200 still lacks the independent scoped assessment,
candidate-bound live-client evidence, and separate owner residual-risk
decision. Production remains undeployed.

## Previous checkpoint — PR #977 and RouterOS reads 2026-11-13 22:29–22:46 UTC

PR #977 merged to main at 22:29:55 UTC as
`f5be30a62fb36e0401b26c275c59d4105b1d0bfe`. Its required checks passed.
Post-merge main CI #43519747932 and CodeQL #43519748282 passed. PR #977 is
documentation-only and did not publish an image. PR #971 remains the latest
published candidate; publication does not prove RouterOS acceptance.

PR #975 merged at 17:55:32 UTC as
741740de016852a9fb5230bead0fe5c04a0ff823. Its required checks and post-merge
main CI #43477581774 and CodeQL #43477581924 passed. It adds a fixed-label
image healthcheck profile to read-only acceptance reports when image identity
is verified; this is registry/config evidence, not a device diagnosis. No
publisher run was triggered, so PR #971 remains the latest published image.

A TLS-verified, read-only Binary API point read at 22:44:17 UTC verified the
running OCI manifest identities for canary and production, but neither matched
the latest published PR #971 candidate. The canary was unhealthy with
healthcheck categories failed, resource unavailable, segmentation fault, and
timeout; its configured reference was digest-pinned but not the candidate.
Production was running with a good healthcheck category and a tag-only
configured reference; its running manifest identity was verified but was not
the candidate. The count-only active-session read returned zero and retained
no session identifiers.

A bounded direct private HTTP probe at 22:46:15 UTC returned HTTP 200 for both
`/healthz` and `/readyz`; readiness was `ready` at the old PR #894 revision. A
paired TLS-verified REST healthcheck classification at 22:46:31 UTC again
reported segmentation_fault with a failed prefix, no per-container override,
and the reviewed legacy default-check shape. The close point samples show the
application responding while RouterOS reports a failed healthcheck; they do
not identify the failing executable or root cause and do not constitute a
soak.

These observations do not establish a healthy rollback baseline, a soak, or
candidate acceptance.

No RouterOS setting, account, container, scheduler, updater, or production
state changed. There was no staging, restart, rollback, or deployment. Issue
#927 remains open and canary acceptance is blocked by the unhealthy baseline;
production remains undeployed.

## Previous checkpoint — RouterOS healthcheck read 2026-11-13 16:42:42 UTC; publication verified 15:05 UTC

PR #971 merged at 14:51:24 UTC as
`ec760fcfd4ed1cffa5e6ba067d997865fd27e03e` after all required PR checks passed.
It adds `image-id` and `layers` to the narrow container read allowlist and
allows `/container/layers/print` only with its explicit narrow `.proplist`.
This fixes a local collector/client query mismatch; it does not change RouterOS
or the application runtime. Post-merge CodeQL #43446742646, main CI
#43446742822, and container publisher #43446742850 passed. The publisher
verified and published PR #971's immutable ARM64 digest
`sha256:a9aa9ab634151ce4c4c3b30ee8ef4bac3c41504ea936cc540a5e8cd1df24112d`;
the stable manifest asset SHA-256 is
`344b7778eb32b9d4c89cecaaa5a0cb532b4c13dec7a426fa0f12bb432fc0c976`.
PR #971 has not been staged and no candidate acceptance or production
deployment is verified.

At 16:26:58 UTC, a separate TLS-verified, read-only REST healthcheck
classification still reported the canary healthcheck as
`segmentation_fault`; its per-container command was absent and the default
command matched the previously reviewed legacy readiness-check shape.
Production's healthcheck category was `good`, its healthy field was true, and
its default command did not match that legacy shape. RouterOS omitted the
container status, running, and canary healthy fields from this narrow response;
the restart count was 0 for both containers. This read did not request image
references, running digests, readiness endpoints, or session data, so it does
not supersede the 15:45 configuration read or verify container lifecycle,
candidate identity, readiness, or acceptance. The faulting executable and root
cause remain unknown. No RouterOS state changed.

At 16:42:42 UTC, a second TLS-verified read-only healthcheck classification
again reported the canary as `segmentation_fault`. A local privacy-preserving
classifier found no explicit utility-prefixed fault marker; raw
healthcheck-status text was not retained. The per-container command remained
absent and the default command matched the reviewed legacy shape. This does
not identify the failing executable or root cause and does not verify lifecycle,
readiness, candidate identity, or acceptance. No RouterOS state changed.

At 15:45:38 UTC, a TLS-verified read-only REST healthcheck read found the
canary still configured to revision
`84a3148de713abe49be0c7be8f21caa652b68dd9` (PR #894), with a digest-pinned
reference and unhealthy lifecycle. Its healthcheck categories were failed,
resource_unavailable, segmentation_fault, and timeout. Production remained
configured at revision `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7` with a
tag-only reference; its lifecycle was running and healthcheck category was
`good`. This narrow REST read did not verify either running registry digest.
The last runtime manifest identity reconciliation was the earlier 14:28
Binary API read and predates PR #971 publication. No post-publication digest
read, candidate staging, or production change is claimed.

The previous TLS-verified read-only Binary API point read at 14:28:43 UTC reported
RouterOS 7.25.1. Runtime manifest identity reconciliation succeeded for both
containers, but neither running image matched PR #965, the latest candidate
published at that time. The canary was unhealthy;
health categories included failed, resource unavailable, segmentation fault,
and timeout. Production was running with health category `good`; its configured
image reference remains tag-only, though its running manifest identity was
reconciled. A count-only active-session query returned zero and retained no
session rows or identifiers.

Earlier direct private canary `/healthz` and `/readyz` GETs at 14:37:16 UTC returned
HTTP 200, with readiness `ready` at the old PR #894 revision. At 14:37:49 UTC,
a TLS-verified healthcheck read found no per-container override and classified
the RouterOS default check as a segmentation fault. The exact failing
executable/root cause remains unknown. These point reads do not establish a
healthy rollback baseline, accept a candidate, or provide a soak. These
readiness probes also predate PR #971 publication. No RouterOS
setting, account, container lifecycle, or production state changed; no staging,
restart, rollback, or deployment occurred. The candidate gate remains blocked.

## Previous checkpoint — PR #966 — 2026-11-13 11:29 UTC

PR #966 merged documentation-only at
`1d765cf7bf64aaffaf30b3937dc43790c3c09b6b`; its required checks, post-merge
main CI, and CodeQL passed. PR #965 remained the latest published image; it was
not staged. Publication did not prove RouterOS acceptance or a running digest.

The TLS-verified Binary API read at 11:03:50 UTC found the PR #894 canary
unhealthy and production running with a tag-only configured reference; neither
running OCI digest was verified. Direct private probes at 11:10:21 UTC returned
HTTP 200 for canary `/healthz` and `/readyz`, with readiness `ready` at the old
PR #894 revision. A TLS-verified REST healthcheck comparison at 11:11:50 UTC
classified the canary as `segmentation_fault`, with no per-container override,
the reviewed legacy default shape, and restart count 0. Production health was
`good`. A bounded filtered RouterOS log query returned no matching fault
records. The PR #965 `--check-only` preflight blocked at
`baseline / canary_unhealthy` with `router_writes_may_have_started=false`. These
observations did not identify the failing executable or cause, accept the
candidate, or establish a healthy rollback baseline. No RouterOS state changed,
no candidate was staged, and no production deployment was claimed.

A fresh read-only WinBox container-list view at 11:28:59 UTC showed the canary
unhealthy and production healthy. The list view did not expose their configured
image references, revisions, or running registry digests. No RouterOS write
was issued during that inspection. The canary fault, safe rollback baseline,
and candidate acceptance remained unresolved.

## Previous checkpoint — PR #964 — 2026-11-13 09:13 UTC

PR #964 merged documentation-only at `496e7e2b4d7882f507cb83da7a20af2373474034` at 08:14:16 UTC. Its required checks, post-merge main CI #43391653789, and CodeQL #43391654829 passed. No application image changed or published; PR #935 remains the latest publisher result and is not staged. Publication does not prove RouterOS acceptance or a running digest.

The latest TLS-verified Binary API lifecycle read at 09:13 UTC found the old PR #894 canary unhealthy and production running with a tag-only configured reference. The canary reference is digest-pinned, production remains tag-only, and neither running OCI digest was verified. A fresh TLS-verified REST container configuration read at 09:03 UTC confirmed those configured references but omitted lifecycle fields. The initial 08:55 UTC Binary API refresh failed because the in-progress client requested `healthcheck-status` before the property was added to its path-specific allowlist; the subsequent 09:13 UTC read succeeded after that local fix. A fresh TLS-verified REST healthcheck read at 09:00 UTC still classified the canary as `failed / segmentation_fault`; no per-container command was present, the default command matched the reviewed legacy readiness-check shape, and restart count was 0. Separate direct private probes at 09:00 returned HTTP 200 for `/healthz` and `/readyz`, with readiness `ready` at old PR #894. A count-only active OpenVPN read at 09:03 UTC returned zero without retaining session details. These point samples neither clear the RouterOS failure nor establish candidate acceptance or a healthy rollback baseline. The failing executable/root cause remains unknown.

The 09:03 UTC count-only active OpenVPN query returned zero without requesting session details. No current disposable-client connection is claimed; client-dependent #200 checks remain deferred. The latest bounded updater source review found five installed scripts and three scheduler records, with all five missing the reviewed canary restore-verification call; this is not approval and no updater was run. The 04:14 UTC PR #935 `--check-only` preflight blocked at `baseline / canary_unhealthy` with no writes. Keep the healthy rollback baseline guard in force.

GitHub issue #785 closed when PR #962 merged. Installed updater reconciliation and healthy canary rollback acceptance remain open follow-up gates under epic #205. Issues #927, #200, and #205 remain open. No RouterOS setting, account, password, container, scheduler, updater, or production state changed; there was no staging, restart, rollback, or deployment. Multi-tenancy remains excluded.

## Privacy-safe healthcheck diagnostics

For RouterOS 7.23 and later, the Binary API acceptance collector requests the
read-only `healthcheck-status` property and emits only fixed categories in the
top-level `healthcheck_status_categories` field. RouterOS documents healthcheck
support beginning in 7.23 and describes the status as including probe output
([Container manual](https://manual.mikrotik.com/docs/containers/)). Raw status
text and command text are discarded. Older supported versions report the
category as `unavailable`.

The raw status is passed through the existing lifecycle normalizer, which
continues to classify failed healthchecks as unhealthy; raw status and command
text are not emitted. The fixed categories are diagnostic only and are not
independently used to determine acceptance. The combined release-acceptance
report does not carry the categories forward. A category such as `good` does
not replace a candidate-bound healthy interval or running-digest verification.

For a runtime image identity matched against its verified GHCR manifest, the
collector also emits
`containers[*].registry_image_config_healthcheck_profile`. This fixed-label
value is classified from the digest-verified image config and never includes
command text. It is `null` unless RouterOS's image ID and ordered layer
descriptors match the registry image identity. Labels distinguish the known
exec-form and legacy shell-form local `/readyz` profiles, an explicitly
disabled or unrecognized check, another check, and unavailable metadata.
This is image-config evidence only: it does not reveal a RouterOS override,
identify which process faulted, or independently pass health or release gates.

## Previous repository checkpoint — 2026-11-13 04:41 UTC

PR #960 merged to main at `2dbd46a8c6acf4a12c12a222fd008d0334f4643a` at 04:27:39 UTC. Post-merge CI #43365671859 and CodeQL #43365671726 passed. PR #960 adds regression coverage proving an unhealthy production baseline blocks before backup verification or any RouterOS write. The latest container-publisher run remains PR #935 run #43174815700, source `3f8fc22ec3166b3074fb54f54c79d6dede256ed4`, with ARM64 manifest `sha256:fd8aa26111eefae378caf95c88909264550f8c9faf3f44dc2cca18d2fd7531bd`; no publisher run followed #960. Publication is not RouterOS acceptance or proof of a running digest. The latest RouterOS observation remains the 03:57–04:14 UTC window below; this documentation refresh did not collect a newer router read.

## Latest RouterOS read-back — 2026-11-13 03:57–04:14 UTC

A TLS-verified Binary API snapshot at 03:59:05 UTC reported the canary unhealthy on its digest-pinned PR #894 reference and production running with a tag-only configured reference. Neither running registry digest was verified.

A TLS-verified REST healthcheck classification at 03:57:38 UTC reported failed/segmentation_fault. No per-container override was present; the default command still matched the previously reviewed legacy readiness-check shape. Lifecycle fields were absent from this narrow REST response; the separate Binary API snapshot supplies the unhealthy lifecycle result. The failing executable and cause remain unknown. Direct private GETs at 03:58:02 UTC returned HTTP 200 for `/healthz` and `/readyz`, with readiness ready at PR #894. A count-only active OpenVPN query during this refresh returned zero and requested no session identifiers or addresses; it does not identify the disposable client. These point samples do not clear RouterOS health or establish an acceptance window. No raw healthcheck command/output, private address, image ID, session identifier, or credential was retained.

A PR #935 `--check-only` preflight at 04:14 UTC returned `preflight_blocked / baseline / canary_unhealthy` with `router_writes_may_have_started=false`. It did not stage the candidate. The 03:59 read still finds an unhealthy canary, so it is not a verified healthy rollback baseline; staging remains blocked. PR #960's regression test covers the distinct unhealthy production-baseline fail-closed path. No RouterOS setting, account, password, container, scheduler, updater, or firmware changed; there was no staging, restart, rollback, updater execution, or production deployment. Client-dependent #200 acceptance remains unverified. Issues #785, #927, #200, and epic #205 remain open; production deployment is not claimed.

## Latest updater source inventory and bounded review — 2026-11-13 03:35–03:45 UTC

The refreshed TLS-verified inventory returned five scripts and three schedulers: two enabled direct name bindings, one disabled script-ID candidate, and zero opaque targets. Source fingerprints and scheduler classifications matched the prior inventory. None of the five sources exactly matched the reviewed template or contained the reviewed canary restore-verification call. A bounded token comparison found no added credential, private-key, destructive-operation, or fetch/download markers; that is not semantic safety approval. No updater was run. Raw source and scheduler text remain in the private operator-controlled record.

## Latest read-only updater inventory — 2026-11-13 03:03 UTC

The TLS-verified collector returned five script records and three schedulers: two enabled direct name bindings, one disabled script-ID candidate, and zero opaque targets. The source fingerprints and scheduler classifications match the prior inventory. No script exactly matched the reviewed template, and all five lacked the reviewed canary rollback/restore-verification call. The bounded marker comparison found no added credential, private-key, destructive-operation, or fetch/download markers; this is not semantic safety approval. No updater was run. The installed updater and staging path remain unresolved under #785.

## Separate updater inventory evidence — 2026-11-11

The checked-in TLS-verifying, read-only RouterOS Binary API collector completed
and wrote a private report classified `inventory_collected_review_required`.
It received five script records and three scheduler records: two direct
bindings and one internal script-ID candidate. No opaque or ambiguous target
was reported in returned data. The redacted collector comparison reported no
exact match to the checked-in reviewed templates; that finding is not a
code-level review of the installed sources. All five source assessments flag
missing canary rollback/restore verification. An earlier, separately supplied
WinBox inspection recorded the inventory identity in a `read,api` group with
write, policy, sensitive, and interactive-service privileges denied, and a
source-address restriction on that user. A later screenshot showed existing
terminal scrollback whose group output included additional privileges beyond
read-only collection. At that earlier inspection, the GUI denied terminal
interaction, so no fresh role read-back was possible. The later policy and API
results below supersede that uncertainty about the group policy; the member's
source-address restriction remains unverified. Exact
identity and address details, raw source, and source fingerprints remain in
the operator-controlled private record. The private source and binding review is summarized below; no installed
script was executed.

## Current inventory-group policy read-back — 2026-11-11

A later read-only WinBox read-back verified the existing inventory group's
exact enabled policies as `read,api,rest-api` and showed one existing group
member. This verifies the group policy and membership count only; the member's
source-address restriction and exhaustive RouterOS visibility were not
rechecked. No account was created and no password was changed. The 13:02 UTC
private inventory report above predates this policy change, so it is not used
as the post-change source/scheduler inventory. Keep the dedicated updater
disabled. This policy read-back is not candidate staging or deployment
acceptance.

At 22:36:36 UTC on 2026-11-11, the TLS-verified Binary API collector completed
a read-only report under this policy. It returned five scripts and three
schedulers: two name-based direct bindings and one internal script-ID candidate,
with no opaque targets and no exact match to the reviewed repository template.
The redacted report is classified `inventory_collected_review_required` and
contains no raw source or scheduler event text. Completed print replies do not
establish exhaustive RouterOS visibility.

A separate private read-only export at 22:45 UTC matched all five source hashes
and all three scheduler classifications to that report. The two enabled
script-run events resolve by unique name to the first returned source. The
disabled event uses `/system/script/run` with the exact internal ID of the
fourth source. MikroTik documents `run` as accepting a script ID or name in the
[RouterOS Scripting reference](https://help.mikrotik.com/docs/spaces/ROS/pages/47579229/Scripting).
This resolves the configured target in the exported set; it is static
relationship evidence only, because the scheduler is disabled and was not
executed. The export and hashes remain private; no source, scheduler event,
identifier, or private network detail is included here.

None of the five installed sources exactly matches the reviewed template. The
offline comparator flags the reviewed canary restore verifier/call site as
missing in every source. The fourth source contains container stop/set/update/
start operations and production references; this bounded static review does not
establish safe execution or rollback. Keep the dedicated updater disabled.
Issue #785 remains open for staging-failure diagnostics and the separately
reviewed canary-only staging/rollback path. This inventory is not a canary
read-back or acceptance result: it does not identify an image digest, embedded
revision, readiness, running health, production-unchanged state, or rollback.
No RouterOS script, scheduler, configuration, container, account, or VPN policy
changed during collection.

## Latest updater inventory and source-hash recheck — 2026-11-12

A fresh TLS-verified read-only inventory at 22:47:34 UTC reported five scripts
and three schedulers: two direct name bindings, one disabled script-ID
candidate, zero opaque targets, and zero exact reviewed-template matches. A
separate offline comparison confirmed all five retained private source hashes
matched that inventory's fingerprints. The bounded source review found the
canary restore-verification call missing in all five sources; marker-based
comparison is not semantic safety approval. The installed updater remains
disabled and unexecuted. No raw sources, scheduler event text, IDs, or private
network details are included here, and no RouterOS setting changed.

## Historical canary checkpoint — PR #894 — 2026-11-04

The isolated canary was configured with the immutable PR #894 ARM64 reference
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-84a3148de713abe49be0c7be8f21caa652b68dd9-arm64@sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581`.
RouterOS read-back showed that reference, the container health marker was
healthy, and the bounded readiness probe succeeded. An authenticated readiness
response returned revision `84a3148de713abe49be0c7be8f21caa652b68dd9`.
Production was not changed.

An authenticated foreground Connections page showed a live Socket.IO transport
with the disposable session active. The session was terminated through the
dashboard's review flow for this acceptance check. Without a page reload, the
active-device count changed to zero, the history row changed to Ended, and the
page showed a fresh SSE fallback. The disposable client later reconnected
automatically and appeared as active on the same page with a fresh SSE update,
also without a reload. This confirms qualitative disconnect delivery, client
reconnect, snapshot repopulation, and one fallback observation; no synchronized
event-latency measurement against the 1,000 ms target was recorded. The test
does not simulate a RouterOS API interruption. The background browser tab had
paused its stream by design; the foreground test tab reopened a fresh live
transport. A 30-minute freshness/resource window has not been completed.

A later same-day in-container probe found both `/healthz` and `/readyz` requests
timing out and RouterOS marked the canary unhealthy. The cause was not
established. After an authorized restart of canary only, RouterOS again showed
the healthy marker. The authenticated readiness revision was not read back
after restart, and no sustained recovery window was measured. Production was
not changed.

**Acceptance status: pending.** Still required for this candidate: connect and
reconnect latency, traffic-sample age, RouterOS API interruption and snapshot
recovery, counter-reset and event ordering/loss/duplication checks, Binary
API/REST parity, Redis outage/restart/recovery, SQLite restore and interrupted
write checks, unauthorized-session and payload/log privacy checks, sustained
resource measurements, and a canary rollback rehearsal. Keep production
promotion gated until these results pass. Do not run the unreconciled installed
RouterOS updater; issue #785 tracks its source and scheduler-binding review.

## Historical checkpoint — 2026-10-30

WinBox read-back showed the canary still configured for PR #862's published
ARM64 immutable tag and matching digest
`sha256:7c47d4a3ec3de83b2218cd3ce417017c92befeb45e967c355e9da9beb3a5b6ac`,
with a healthy marker. Production still showed the older immutable image tag
associated with PR #788. Neither container was changed. RouterOS PPP Active
Connections showed one active test tunnel, but the canary dashboard sign-in
request remained pending, so the session could not be correlated with
authenticated dashboard telemetry. Event delivery, latency, freshness,
reconnect, and snapshot recovery remain unverified for PR #893. This is not a
soak or acceptance result.

The read-only WinBox review also found five known updater-related script entries
and three scheduler entries. The project updater scheduler was disabled with
zero runs and an unresolved event binding. No updater or script was executed;
no router account, policy, certificate, VPN profile, or container was changed.
Keep the updater disabled until installed source and scheduler bindings are
reconciled and reviewed staging and rollback steps are available. No PR #893
staging or production promotion is claimed.

## Historical checkpoint — 2026-10-29

WinBox showed the canary container's configured digest prefix matching PR #862's
published ARM64 digest, while production still displayed the immutable tag
prefix for PR #788. The list showed the canary and production rows with `H`
markers and Redis with `R`; this is a point-in-time UI observation, not a
resource soak. The PPP Active Connections table was empty. Public `/readyz`
requests returned HTTP 200 Cloudflare Access sign-in HTML in both environments,
not application readiness JSON; direct private-container readiness probes from
the workstation timed out. A fresh Cloudflare Access-authenticated readiness
read returned revision `445c1d5ca0f28174629be8e8cd94f04de132f0fc` (PR #862), not
PR #885. PR #885 staging remains unverified, and no live-session acceptance or
production promotion is claimed. RouterOS configuration was not changed.
A follow-up WinBox read after the owner reported reconnecting still showed zero
PPP Active Connections; the reported client session is not yet corroborated by
RouterOS or authenticated canary telemetry.
The WinBox System > Resources view showed a router-wide point sample of 6% CPU,
646.7 MiB free memory of 1024 MiB, 760.5 MiB free disk of 1024 MiB, and 0.0%
bad blocks. This is not dashboard-container attribution or a sustained soak.

The preserved 2026-10-28 operator-transcribed updater manifests were rechecked
offline on 2026-10-29. The project-updater subset lists three non-exact copies;
all three lack the reviewed canary restore verifier. The larger five-script,
three-scheduler manifest is explicitly non-exhaustive. It records two enabled
scheduler entries invoking a separate `autoupdate` script and one disabled
project-updater scheduler with zero runs whose `/system/script/run *8` target
remains unresolved. The comparator's credential, private-key, destructive-
operation, and fetch-marker heuristics reported no added markers; this is not
a safety approval. The original invalid-request cause was not recovered from
the retained audit bundle and remains unknown. No script or scheduler was run
or changed; keep the project updater disabled.

## Historical candidate status — PR #862 and PR #893 — 2026-10-30

PR #862 was published and has immutable architecture tags and digests recorded
in [`RELEASES.md`](RELEASES.md). An earlier WinBox readback showed a configured
image digest prefix matching its published ARM64 digest and container status
`HEALTHY`, with one point-in-time Stats sample. This supersedes the older #785
and #200 comments that said it had not been read back. A fresh authenticated
readiness response returned PR #862 revision
`445c1d5ca0f28174629be8e8cd94f04de132f0fc`, confirming the canary was not
running PR #885 at that historical observation. At that time PR #893 was the
latest published image and no post-publication RouterOS read-back was available.
Sustained health/resource impact and the soak remained unverified then.

Candidate-specific session-event, traffic-freshness, latency, reconnect,
snapshot-recovery, and authorization evidence were unavailable for PR #893 at
that checkpoint. RouterOS later showed one active test tunnel, but it was not
correlated with an authenticated dashboard; the canary browser remained at its
sign-in page.
A 30-minute candidate-bound soak, Redis failure/recovery checks,
SQLite backup/restore rehearsal, counter-reset and event-integrity checks, and a
candidate-specific rollback rehearsal remain outstanding. Production
promotion is not claimed. The installed RouterOS updater and scheduler bindings
remain unreconciled and the updater was not run; do not use it until its source
and promotion behavior are reconciled.

## Previous deployment checkpoint — PR #745 — 2026-10-15

The isolated canary was updated to PR #745's exact ARM64 tag,
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-ad3cd3df72ea8a6dbb08e3a7b5ac0e97d19a5ed6-arm64`.
RouterOS read-back confirmed that tag and reported `healthy=true`. Its
published registry digest was
`sha256:4b3a0fbf6ad3943ce05bbd256f3d2930e2fa89808ccded46779066a484b6b66e`;
RouterOS reports the configured tag, not a local OCI digest. The previous
canary tag was
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-6dd53022523766a5371628dfe158286072494bf4-arm64`;
it is the rollback target for this canary only. The production container and
its data were not changed. The published digest is bound to the tag by the
verified publisher workflow.

One immediate post-start resource sample showed 0% CPU and 40,116,224 bytes
(about 38.3 MiB) of canary memory. This is a single snapshot, not a resource
soak or capacity result. An unauthenticated request to the canary edge returned
HTTP 302 with TLS verification successful, consistent with the configured
access gate; this does not verify an authenticated dashboard session or
application readiness. The active VPN session count was zero at the RouterOS
check. Consequently, session-event latency, traffic freshness, connect and
disconnect delivery, reconnect/snapshot recovery, and Redis delivery under
live traffic were not measured. SQLite restore and canary rollback were not
rehearsed in this checkpoint.

**Result: deployment/startup check passed for the historical PR #745 candidate;
acceptance remains incomplete. Do not carry that result forward to later
candidates, including PR #761 and PR #767, or promote a candidate to production
on the strength of this checkpoint.** The
controlled, candidate-matched acceptance window below must still collect its
required samples and recovery evidence. Keep exact router
addresses, credentials, session details, and raw logs in private
operator-controlled records.

## Previous candidate status — PR #761

The PR #761 candidate is a prior published image. It was not deployed to
RouterOS and has no hardware-acceptance result; later published candidates
#767, #772, and #776 superseded it before PR #778 became the latest published
runtime. At that checkpoint, PR #776 was the latest candidate-bound canary
record.

## Previous candidate status — PR #767

The PR #767 image is published. On 2026-10-19, RouterOS read-back confirmed the
exact ARM64 immutable tag
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-19f7ca90915871d5cfa9e68f356f62dadc90ddf8-arm64`
and reported the canary healthy after start. The published ARM64 digest is
`sha256:dd78656ff241eb090cba52c3825a5421b902983a139b9f91403f82f2109586d5`.
The authenticated dashboard and Connections page loaded and displayed the
Socket.IO live indicator. RouterOS and the rendered Connections page both
showed zero active sessions/devices and an empty active-device list.
Production remained on its prior image. The previous canary tag,
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-e8af615c42145b9b6a1ea44bee9b217ffc5dc4be-arm64`,
is the identified rollback target; rollback has not been rehearsed.

This is point-in-time deployment and application-readiness evidence only. The
30-minute window, live connect/disconnect and traffic measurements, reconnect
and snapshot recovery, event/counter integrity, resource soak, Redis/SQLite
recovery, and rollback remain unverified. Do not promote until the complete
pre-promotion report passes and rollback is rehearsed. No resource minimum or
cross-model/version certification is inferred. See the
[current release record](RELEASES.md#published-images) and
[acceptance report](LIVE_TELEMETRY_ACCEPTANCE_REPORT.md).

## Previously published runtime — PR #794 (post-publication staging unverified)

PR #794 merged as `beba66c0f36231511ec1b9cc664f2be39a128750`. Its immutable
RouterOS ARM64 image is
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-beba66c0f36231511ec1b9cc664f2be39a128750-arm64`
with digest
`sha256:1dad53e8e89acab230ae69703cec319a64ce472ca1336c491d7aa13e022f96f5`.
The AMD64 tag and digest are in `RELEASES.md`. Main CI run #39984997001 and
publisher run #39984997106 passed, including both architecture runtime smoke
tests and provenance/SBOM attestation verification. PR #794 enforces a
same-origin WebSocket handshake and removes session-cookie bearer identifiers
from the admin-session inventory. No post-publication staging is recorded for
this image on RouterOS. Do not treat publication as hardware compatibility or
acceptance evidence.

## Previously published runtime — PR #793 (RouterOS staging unverified)

PR #793 merged as `fbcbe96ff9fc56ffa5b0f750b8e72d59fbeeb164`. Its immutable
RouterOS ARM64 image is
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-fbcbe96ff9fc56ffa5b0f750b8e72d59fbeeb164-arm64`
with digest
`sha256:b3d347184b016851d6e0b43135ee2831ebb2ba7e3dc5f4bca2270e8fa4c5bc10`.
The AMD64 tag and digest are in `RELEASES.md`. Main CI run #39941787724 and
publisher run #39941787902 passed, including both architecture runtime smoke
tests and provenance/SBOM attestation verification. PR #793 bounds Engine.IO
polling clients and ASGI authorization waits and updates release-acceptance
runbook coverage. No RouterOS staging for this image is recorded. Do not treat
publication as hardware
compatibility or acceptance evidence.

## Historical candidate-bound canary record — PR #776 (healthy startup; acceptance pending)

PR #776 merged as
`c4b4b76793b2454e81362867d8654962627de6fa`. Its immutable ARM64 image is
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-c4b4b76793b2454e81362867d8654962627de6fa-arm64`
with registry digest
`sha256:8b5dfa0d2c4fae542e0c560576a91432812823ebe55ecc6bcad7bbfa7c0e922e`.
The AMD64 image digest is
`sha256:fad2b337196e5fe09d2040acb3353e4acc5fe2d894bc49866a0470369c75d4f9`.
Main CI run #39867875857 and publisher run #39867875877 passed. Provenance
attestations verify against the repository's container workflow and exact
source commit. The manual canary-only updater was invoked on 2026-10-23;
the latest recorded read-back confirmed the exact tag and healthy startup. The updater is no longer
active and no completed 30-minute sample record was verified; readiness is not
passed. A connected-user change appeared in the open dashboard without manual
refresh, but exact latency was not timed. A canary sign-out attempt was
rejected by the origin check and did not revoke the session; investigate this
without weakening origin or CSRF protections. Production was not changed.

The current acceptance window must still capture session latency and traffic
freshness, reconnect/snapshot recovery, event and counter integrity, Binary API
versus REST parity, Redis delivery/recovery, resource impact, SQLite restore,
rollback, and deployed security/privacy checks. Do not promote or create v2.8.0
until the candidate-matched acceptance report passes and rollback is rehearsed.

## Previous candidate status — PR #772 (2026-10-19)

PR #772 merged as
`624bfbf032396b3b2b21cab1a659985b6d580f79`. Its ARM64 immutable image is
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-624bfbf032396b3b2b21cab1a659985b6d580f79-arm64`
with registry digest
`sha256:b341f063e405283ea1647670073665375aa3213300afd3b2b4076e7039377fbd`.
The AMD64 image digest is
`sha256:2cf79dfecf4231f8b33c9e675d64982adc392197ab428dbccde803d2e7bd1721`.
Main CI and the publisher completed successfully; detached provenance and SPDX
SBOM attestations, published-runtime smoke, and stable-manifest read-back
passed. The merged change sets the app process core-dump limit to zero before
startup; it does not configure or verify the RouterOS host's dump collector.

On 2026-10-19, RouterOS read-back reported the PR #772 immutable tag and a
healthy container on the isolated canary. The post-start check found zero
active VPN sessions. This is point-in-time startup evidence only; no production
deployment was performed for this candidate. Its
30-minute canary soak, live-session events and freshness, reconnect/snapshot
recovery, event integrity, resource impact, Redis/SQLite recovery, deployed
security checks, and rollback rehearsal are all **not verified**.

This is historical evidence only. PR #793 was the latest published runtime
when this checkpoint was written; PR #794 superseded it at that time, followed
by later publications including PR #798 and PR #817. PR #776 was the latest
recorded canary candidate in its own historical checkpoint. PR #806 was the
last candidate-bound read-back when this section was written; that checkpoint
has since been superseded by PR #894 above. A subsequent WinBox read-back
showed PR #806's embedded revision healthy, but did not read the full configured
tag or digest. Use the exact candidate and its recorded acceptance status
above for any new acceptance run. Do not treat image
publication or startup health as the required 30-minute acceptance window. Do
not promote until the complete candidate-specific report passes and rollback
has been rehearsed.
The PR #497 rollback/readiness results described in the [historical release
record](RELEASES.md#previously-published-mainline-image-pr-497-2026-10-05)
remain historical and do not prove current-candidate canary readiness or rollback.
See the [installation compatibility
matrix](INSTALLATION.md#compatibility-and-support-matrix) and [historical release record](RELEASES.md#previously-published-mainline-image-pr-497-2026-10-05).

- Use one immutable candidate for the canary, such as
  `ghcr.io/<owner>/mikrotik-openvpn-gui:sha-<40-character-commit>-arm64@sha256:<64-hex-digest>`.
  Record the exact pinned reference and digest. Verify the target RouterOS
  version accepts and reads back this form before staging. For a pre-promotion run, also record
  production's separate prior image, tag, digest, and revision; each
  `/readyz` result must match its environment's recorded image. After promotion,
  both environments should identify the candidate.
- Use RouterOS 7 with the Container package enabled. ARM64 hardware uses the
  `-arm64` image; CHR/x86 evaluation uses `-amd64`. ARM32 is unsupported.
- Use a canary router, CHR, or an isolated maintenance window. Take an
  encrypted RouterOS backup first.
- Keep `/data` (SQLite state) and `/config` (trust material) on dedicated
  router storage mounts. Reuse neither a production mount nor a root filesystem
  path for the canary.
- Use a disposable dashboard account and VPN profile. Keep management access on
  HTTPS and keep the router REST service private.

## Record the environment

Redact names, addresses, serials, and mount paths before attaching results.
Record only the facts needed to reproduce a compatibility result:

```routeros
/system/resource/print
/system/package/print where name~"container"
/container/print
```

Do not use or copy `/container/print detail` or container environment-list
output into an acceptance record: detailed RouterOS output may expose Redis
URLs/passwords or other secrets. Capture only the selected non-secret fields
needed for the test, and keep raw terminal output private. Apply the same rule
to WinBox/WebFig: the Containers table's environment column and its
accessibility representation may contain complete values even when the UI
visually clips them. Do not capture, copy, export, or paste that view or its
accessibility tree into chat, tickets, logs, or repository artifacts. Use the
allowlisted acceptance collector or record only non-secret status fields.

Include RouterOS version, architecture, candidate tag/digest, and whether the
test is physical ARM64 or CHR/x86.

## Acceptance checklist

| Check | Pass condition | Evidence to record |
| --- | --- | --- |
| Image and state | Container reaches `running` using the exact pinned candidate. | Tag, digest, and redacted container state. |
| Readiness | Private `/readyz` reports `ready` and the expected immutable revision. | Status and revision only. |
| Router reachability | Dashboard service-health view can read RouterOS through the configured private path. | Pass/review/fail only. |
| Dashboard exposure | HTTPS or direct-IP access matches the chosen installation path; REST is not public. | Chosen path and pass/fail. |
| OpenVPN inventory | Existing service and certificate inventory load without mutation. | Counts only. |
| Disposable profile | Create, download, and validate one disposable profile; then remove or suspend it. | Action outcomes, never the profile. |
| Persistence | Restart the canary container; dashboard state remains on its mounted `/data`. | Restart and pass/fail. |
| Rollback | Previous immutable candidate can be selected and started. | Previous revision and pass/fail. |

For a private VETH path, probe only from an approved management host or the
router-local controller. An example is:

```text
http://<private-container-address>:8080/readyz
```

Do not expose that probe to the public internet. A production controller should
validate the revision before it promotes the candidate.

## Rollback rehearsal

Keep the previous immutable image reference before updating the canary. If the
candidate does not pass, stop it and restore that exact prior reference:

```routeros
/container/stop [find where name="<canary-container>"]
/container/set [find where name="<canary-container>"] remote-image="<owner>/mikrotik-openvpn-gui:sha-<previous-commit>-arm64@sha256:<previous-64-hex-digest>"
/container/update [find where name="<canary-container>"]
/container/start [find where name="<canary-container>"]
```

Replace the examples locally. Do not commit real values. Confirm the restored
container becomes ready before ending the maintenance window.

## Redacted result template

```text
Candidate revision: sha-<40-character-commit>
Image digest: sha256:<digest>
RouterOS: <major.minor.patch> / <architecture>
Environment: physical ARM64 | CHR/x86
Readiness: pass | review | fail
Dashboard-to-RouterOS read: pass | review | fail
Disposable profile lifecycle: pass | review | fail
Persistence after restart: pass | review | fail
Rollback rehearsal: pass | review | fail
Notes: <no credentials, addresses, hosts, profiles, or exports>
```

## Collect a bounded app-health window

Keep the canary's private readiness path distinct from its browser/metrics
origin. RouterOS or an approved management host can probe the canary's private
`/healthz` and `/readyz` addresses without public DNS, NAT, or a reverse proxy.
That path is sufficient for an isolated image-start/readiness soak, but it does
not prove authenticated UI behavior, live telemetry delivery, or metrics.

For those app-level checks, provide a dedicated HTTPS origin routed only to the
isolated canary through the approved reverse proxy and access-control layer.
It must not share a route that resolves to production, and the canary's
`PUBLIC_ORIGIN` must match that dedicated origin before browser checks begin.
Never expose the container port directly. If the dedicated route is not ready,
continue private readiness checks where possible and mark the authenticated
acceptance window incomplete; do not send canary probes to production.

`scripts/collect_release_acceptance.py` requires a completed redacted report
from `scripts/collect_routeros_acceptance.py` via `--routeros-report` for any
passing release-acceptance phase. Run both samplers concurrently; omitting,
failing, or window-mismatching RouterOS evidence prevents a passing result.
The RouterOS report summarizes failed reads with fixed collection-stage and
error categories, and reports Binary API/REST parity mismatches by an
allowlisted field name. It never retains exception text, URLs, credentials, or
raw RouterOS response data.
The app collector samples `GET /healthz` and
`GET /readyz` on both private app origins. Post-promotion collection also
samples authenticated aggregate `GET /metrics` in both environments. During
`canary-prepromotion`, it samples metrics only from canary; production is checked
for health, readiness, and its separately recorded prior revision, without
requiring that older image to expose the candidate's metrics schema. Prefer
separate API tokens scoped only to `health.read`: `--canary-api-token-env` and
`--production-api-token-env` load each token from a named environment variable
and send it only as a bearer credential to that environment's `/metrics`
endpoint. The readiness probes `/healthz` and `/readyz` never receive
credentials. Token-bearing metrics probes require HTTPS, and each metrics URL
must match its environment's readiness origin exactly. The canary-prepromotion
phase does not load or require a production token. Use distinct, short-lived
tokens and revoke them after the acceptance window. The older `--cookie-env`
option remains available for compatibility, but a single session cookie is
broader and may be sent to both enabled metrics origins. Credentials and probe
origins are never written to the report. It checks each readiness revision
against its own immutable image tag, records the observation window and sample
gaps, and requires complete Redis/outbox health and process-observation metrics
wherever metrics are part of that phase. Missing or incomplete required metrics
fail closed and clear any caller-supplied Redis success claim.
Process-observation ages for session events and traffic samples are not
end-to-end RouterOS-to-browser latency.

The collector also fails the release gate when any known session-event
process-observation age exceeds 2 seconds; unknown ages fail separately. This
2-second freshness bound applies to the process observation-age signal only
and does not replace the separate 1-second session-change delivery target.
Reconnect acceptance requires a positive, reset-free supervisor reconnect
counter delta during the collection window plus an observed last-connected
timestamp in that window. Full RouterOS snapshot recovery additionally
requires the supervisor's last-full-snapshot timestamp to be observed in the
same window at or after that reconnect. The dashboard gateway's client
snapshot-recovery counter is retained as corroborating evidence, but cannot by
itself establish RouterOS full-snapshot recovery. Caller-provided booleans do
not override missing, zero, reset, out-of-window, or incorrectly ordered
measurements.

The RouterOS acceptance window must observe at least one active VPN session
(`active_vpn_sessions_max >= 1`). A zero-only session window fails; the client
may be disconnected during controlled reconnect testing, so the minimum count
is informational and need not remain positive for the entire soak.

Use `--phase canary-prepromotion` for a candidate soak before promotion. The
evidence records the candidate image/revision for canary and production's
separately recorded prior image/revision. The collector checks each deployment
against its own recorded revision throughout the window and requires
production to remain on a different prior immutable image from the canary
candidate. The default `--phase postpromotion` is for verification after
promotion and requires canary and production to report the same candidate
image/revision. In `canary-prepromotion`, the candidate canary and the prior
production image tag/digest pairs are both checked against GHCR; production
metrics are not required. In `postpromotion`, both canary and production
tag/digest pairs are checked; any required registry digest that is unavailable
or mismatched fails closed. This verifies registry artifact identity, not the
bytes cached on the router. The report declares the registry-check scope, and
the final evaluator reports
`promotion_eligible` for a passing pre-promotion candidate gate and
`production_accepted` only for a passing post-promotion collection. A
pre-promotion report does not assert production acceptance. After promotion,
run the collector again with `--phase postpromotion`, both environments on the
candidate, and both metrics origins supplied; only that passing report marks
production accepted. The prior-production baseline contributes only health,
readiness, revision, and sample-coverage evidence; its older transport,
resource measurements, and data-plane exercise claims are omitted from the
pre-promotion acceptance report and must be verified against the candidate
after promotion.

The collector uses read-only HTTP GET/HEAD probes against the private app and
GHCR and never changes RouterOS/container configuration, promotes an image, or
performs rollback. The local SQLite rehearsal writes only a temporary restore
copy and removes it; the source database/backup remains read-only. A passing
collection is not a promotion action and does not execute or prove the required
rollback rehearsal; that remains a separate controlled RouterOS procedure.

### Redis recovery CI and canary rollback evidence

The passing collector requires `--redis-recovery-run-id` and
`--rollback-report`. The Redis report is produced by the `redis-integration`
CI job and uploaded as `redis-recovery-<full-source-sha>`. The collector uses
the authenticated GitHub CLI to verify the run metadata, download the exact
artifact from a successful `main` push for the candidate revision, and verify
its cryptographically signed GitHub artifact attestation against the CI
workflow and exact source commit. A separate, main-push-only attestation job
receives the OIDC and attestation permissions; the integration-test job stays
limited to read-only repository contents. A
pull-request merge-ref SHA is not the eventual main commit. The report shape is
illustrated in [`redis-recovery-evidence.example.json`](redis-recovery-evidence.example.json).
The example is synthetic and must not be submitted as real test evidence. It is
source-integration evidence for Redis outage, restart, backlog replay, and
duplicate handling; it explicitly sets `runtime_image_digest_verified: false`
and does not prove that Redis behavior was exercised inside the deployed image.
Reports older than seven days, for a different commit, with missing/skipped
scenarios, or with extra fields fail closed. Keep CI logs and Redis payloads out
of the release report.

The rollback report must be captured by
`scripts/collect_rollback_acceptance.py`; do not hand-author the checkpoint
booleans or timestamps. It reads both dashboard containers through authenticated
RouterOS Binary API and REST, independently checks both `/readyz` origins, and
fails unless those observations agree. Probes are restricted to the collector's
two approved HTTPS host allowlist entries for canary and production; IP
literals, plaintext HTTP, nonstandard ports, and arbitrary hosts are rejected.
Keep the approved origin values in the local environment and out of reports.
It prompts for six ordered
canary-only stages; it does not issue RouterOS commands or modify production.
Use the redacted shape in
[`rollback-rehearsal-evidence.example.json`](rollback-rehearsal-evidence.example.json)
only to understand the schema, never as real evidence. The source observations
must show production unchanged, the canary candidate healthy and ready, rollback
to the exact previous image, and candidate restoration before its soak. The
RouterOS-configured image tag is read back; the collector does not claim that
the router's cached image digest was verified. The report is explicitly
`operator-attested-unsigned`: its schema and values are validated, but the saved
file is editable and is not cryptographic proof that the historical API reads
occurred. It cannot by itself establish cryptographically verified acceptance.
Keep it private and never include router addresses, credentials, user data, or
raw logs.

Run the rollback capture before the candidate soak, with read-only RouterOS
API/REST credentials supplied via the documented environment variables (or
entered at hidden prompts). Readiness URLs must use the exact locally configured,
allowlisted environment origins over HTTPS. Do not put those origins in evidence
files.

```powershell
python scripts/collect_rollback_acceptance.py `
  --output private-rollback-rehearsal.json `
  --candidate-image ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-<candidate-sha>-arm64@sha256:<candidate-digest> `
  --candidate-digest sha256:<candidate-registry-digest> `
  --previous-canary-image ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-<previous-sha>-arm64@sha256:<previous-digest> `
  --production-image ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-<production-sha>-arm64@sha256:<production-digest> `
  --canary-url $env:VPN_CANARY_ORIGIN `
  --production-url $env:VPN_PRODUCTION_ORIGIN
```

Set those environment values locally to the two allowlisted origins before
running the command. The example uses placeholders; replace them locally. The
capture remains read-only and asks the operator to perform each canary
transition between checkpoints. Never promote production as part of this drill.

### Certificate lifecycle acceptance evidence

Any collection marked `passed: true` must include a
`certificate_lifecycle_acceptance` object. Use
[`certificate-lifecycle-acceptance.example.json`](certificate-lifecycle-acceptance.example.json)
as the separate redacted report supplied with
`--certificate-lifecycle-report`. The collector attaches only its validated,
allow-listed projection to the release evidence. Missing or invalid evidence
fails closed and prevents `promotion_eligible` and `production_accepted`.

This canary-only record must match the exact immutable image tag and OCI digest
in the canary deployment record. Its timezone-aware timestamps must be ordered
from replacement testing, failed-renewal rollback read-back, RouterOS
revocation read-back, fresh/loaded CRL read-back, existing-session read-back,
fresh-connection rejection, and dashboard-state distinction verification.
Evidence may be at most 24 hours before the collection start and no later than
five seconds after its end. The existing session outcome must explicitly be
`terminated` or `remained_active`; the gate does not assume revocation
terminates an already-established tunnel. A fresh connection must be verified
rejected after the revocation/CRL checks.

The record is an operator attestation validated for schema, ordering, freshness,
and candidate identity—not a cryptographic signature or independent proof that
the RouterOS actions occurred. The output marks it with
`evidence_provenance: operator_attested` and `independently_observed: false`.
Perform the controlled test on canary, including
replacement before retirement and a failed-renewal rollback path. Do not put
certificate subjects or serials, usernames, addresses, profile bytes, private
keys, credentials, screenshots with identifying content, or raw logs in the
report. The two privacy fields must remain `false`; unknown fields are rejected
so private data cannot be silently copied into the acceptance output. CA-wide
rotation remains out of scope.

The sampled release gate fails if any session-event, traffic-freshness, or
gateway-delivery latency sample is unknown, even if other samples in the window
are valid. At the end of each environment's observation window, the Redis
outbox must be drained and its dead-letter count must be zero; missing or
unknown outbox metrics, any non-zero pending count observed during the window
(even if it later drains), or any dead-lettered event observed in the window
fail acceptance. This prevents a single fresh final sample or successful
publish from masking a transient backlog, delivery gap, or stuck queue.
For session-event and traffic freshness, the collector compares each age gauge
with its paired source timestamp and the scrape time; missing, contradictory,
or stale source timestamps fail the same window. Redis must be configured and
reported available in every metrics sample, not merely in the final scrape;
the last successful publish must also remain no older than 120 seconds at each
sample.

The final release evaluator requires the collector's timestamped result; a
deployment-only evidence file cannot pass. Its collection window must cover at
least 30 minutes, match both deployment observation windows, and end no more
than 15 minutes before evaluation. Timestamps more than five minutes in the
future fail closed to tolerate only small clock skew. The standalone telemetry
evaluator applies the same 15-minute freshness and five-minute future-skew
limits to its latest sample. Rerun the read-only collector when evidence is
stale; do not edit timestamps by hand.

## Browser and stream evidence for the release gate

A passing candidate window also requires the redacted report from
`scripts/telemetry_stream_observer.py` and the structured result of
`scripts/telemetry_acceptance.py`, captured concurrently with the app and
RouterOS collectors over the same 30-minute canary window. The Socket.IO
observer only accepts an explicitly named canary/development HTTPS origin; it
does not record event payloads, identities, addresses, or credentials.

The telemetry-acceptance evaluator emits a
`vpn-dashboard-telemetry-acceptance-v3` aggregate with its sample window,
browser-visible connect/disconnect and traffic-update counts, transition
latency p95 and maximum, maximum traffic-sample age, sequence/gap/duplicate/order counts,
and reconnect-test outcome. The release collector takes only those allowlisted
aggregates; it does not copy raw NDJSON records or extra caller fields into the
final evidence. A passing window requires visible connect and disconnect
transitions without refresh, visible changing traffic updates, every measured
session transition at most 1,000 ms (with p95 retained as a summary), session-event
and traffic-sample ages at most 2 seconds,
at least 30 sequence observations, zero sequence gaps/duplicates/out-of-order
events, and a successful API-interruption plus snapshot-recovery test. The Socket.IO
observer independently requires a reconnect, a snapshot after that reconnect,
a connected stream at the end, and clean sequence continuity. Either report
missing, failed, stale, shorter than 30 minutes, or outside the app-collector
window by more than five seconds fails closed. Report end times must also be
no more than 15 minutes old when evaluated. The final release evaluator
revalidates the reports and matching window rather than trusting the
collector's `passed` flag alone. The release-collection CLI invokes that
central evaluator after joining RouterOS, stream-observer, and browser evidence;
its exit status therefore includes rollback and production-protection gates,
not only collection and telemetry sub-gates.

Run these captures concurrently from separate trusted local terminals. Keep
the NDJSON input and observer output private; never place raw event frames,
identities, addresses, or secrets in either file:

```powershell
# Set VPN_CANDIDATE_SHA to the exact full lowercase commit SHA for this image.
# Terminal 1: authenticated, redacted Socket.IO observation of the canary.
python scripts/telemetry_stream_observer.py `
  --canary-origin https://<approved-canary-origin> `
  --expected-revision $env:VPN_CANDIDATE_SHA `
  --cookie-env VPN_CANARY_COOKIE `
  --duration-seconds 1800 `
  --output private-stream-observation.json

# Terminal 2 / trusted browser harness: capture redacted
# sample/session/traffic/reconnect records during the same window into
# private-telemetry-acceptance.ndjson. Include one timestamped
# deployment_identity record with the fixed canary origin and candidate SHA;
# the release collector verifies it against repeated direct /readyz
# observations covering this same window. A one-shot standalone readiness
# check cannot establish soak identity.

# Terminal 3: app plus RouterOS collection, started within five seconds of the
# other captures. The observer report is read after the soak ends.
python scripts/collect_release_acceptance.py `
  --input private-evidence.json `
  --output private-collected-evidence.json `
  --routeros-report private-routeros-window.json `
  --stream-observer-report private-stream-observation.json `
  --telemetry-acceptance-input private-telemetry-acceptance.ndjson `
  --canary-url https://<private-canary-origin> `
  --production-url https://<private-production-origin> `
  --canary-sqlite-backup private-canary-backup.sqlite3 `
  --canary-metrics-url https://<approved-canary-origin> `
  --canary-api-token-env VPN_ACCEPTANCE_CANARY_TOKEN `
  --duration-seconds 1800 --interval-seconds 60 `
  --phase canary-prepromotion
```

The telemetry acceptance NDJSON is operator/harness input, not output from the
evaluator. Use real UTC epoch timestamps and the strict record schema in
`docs/LIVE_TELEMETRY_CANARY.md`; do not infer browser rendering from an idle
stream or the Socket.IO observer. If any input is missing or invalid, rerun
the full window instead of editing timestamps or pass flags.

Start from the [evidence schema example](release-acceptance-evidence.example.json)
and fill its RouterOS-only and remaining exercise results locally. Keep that
file private. For SQLite restore, pass a private local backup file with
`--canary-sqlite-backup`; post-promotion runs also require
`--production-sqlite-backup`. Use a consistent SQLite backup made with the
application's SQLite Backup API (or an equivalent WAL-aware backup), not a
copy of only the main database file while WAL writes are active. The collector
opens each source read-only, restores it with SQLite's Backup API into a
temporary local copy, checks integrity, schema, and per-table row counts, and
removes the temporary copy. It enforces a 30-second deadline across SQLite
queries and backup work. On Windows it sets and verifies a protected ACL for
the current user on both the temporary directory and database file; on POSIX
it verifies owner-only directory/file modes. Failure to secure either path
fails closed. In pre-promotion mode it does not open or inspect a production
backup. Backup paths, filenames, database values, and schema text
are never included in the report. The input's `sqlite_restore_verified` and
timestamp fields are ignored and overwritten by this rehearsal. A missing,
oversized, unreadable, corrupt, or non-application backup fails that
environment's restore gate; it cannot pass using an optimistic input boolean.
The report exposes only whether row counts matched, never the counts themselves.
The v3 restore report binds each result to the immutable candidate image tag,
source revision, and registry digest. CI also exercises a WAL-backed source,
preflight low-space rejection, and interrupted-copy cleanup. These tests do
not simulate every real filesystem failure mode; an unexpected mid-copy disk
error is reported as restore failure, not as proof that the source was intact.

The collector also overwrites app health, readiness, timestamps, sample
counts, sample gaps, and Redis publish evidence. Unknown input fields are
dropped from output. Metrics output is restricted to aggregate health, Redis,
and outbox numbers; response bodies, labels, URLs, tokens, and cookies are
never written to the report. Create a separate one-hour API token for each
environment with only the `health.read` capability, and enter the canary token
at a secure PowerShell prompt for the pre-promotion run. The collector does
not create or revoke tokens:

The operator-measured session-event latency maximum and p95 must include measurement start/end
timestamps no more than 15 minutes before the collector window begins (or
during that window). The restore rehearsal is performed and timestamped by the
collector. Canary rollback and production-protection checks remain operator
exercises and must be timestamped within the preceding 24 hours (or during the
window). Missing, future-dated, or older exercise claims fail acceptance; do
not copy results from an earlier release. Local evidence files are not
cryptographic attestations and can be edited after collection. Release reports
therefore include an `evidence_authenticity` projection: Redis source evidence
is marked `github-attestation-claim-verified-during-collection-not-reverified-offline`,
meaning the collector verified the source artifact at collection time but the
local evaluator does not reverify that signature; rollback read-backs are
operator-attested and unsigned, and the final local report is unsigned. A `passed` value means
recorded acceptance gates passed under those stated evidence assumptions; it is
not a cryptographic signature over the overall report.

```powershell
$secureCanaryToken = Read-Host 'Canary health.read API token' -AsSecureString
try {
  $env:VPN_ACCEPTANCE_CANARY_TOKEN = [Net.NetworkCredential]::new('', $secureCanaryToken).Password
python scripts/collect_release_acceptance.py `
  --input private-evidence.json `
  --output private-collected-evidence.json `
  --routeros-report private-routeros-window.json `
  --redis-recovery-run-id 123456789 `
  --rollback-report private-rollback-rehearsal.json `
  --stream-observer-report private-stream-observation.json `
  --telemetry-acceptance-input private-telemetry-acceptance.ndjson `
  --canary-url https://<approved-canary-origin> `
  --production-url https://<approved-production-origin> `
  --canary-sqlite-backup private-canary-backup.sqlite3 `
  --canary-metrics-url https://<approved-canary-origin> `
  --canary-api-token-env VPN_ACCEPTANCE_CANARY_TOKEN `
  --duration-seconds 1800 --interval-seconds 60 `
  --phase canary-prepromotion
python scripts/release_acceptance.py --input private-collected-evidence.json `
  --output private-acceptance-report.json
} finally {
  Remove-Item Env:VPN_ACCEPTANCE_CANARY_TOKEN -ErrorAction SilentlyContinue
  $secureCanaryToken.Dispose()
}
```

After promotion, repeat with separately provisioned canary and production
`health.read` tokens, supplying both token-environment flags, both metrics
origins, and both `--canary-sqlite-backup` and
`--production-sqlite-backup` paths. Clear both environment variables and
dispose both secure strings in the `finally` block. In `canary-prepromotion`, a production token is neither
read nor required. If the compatibility `--cookie-env` option is used instead,
the cookie is sent only to enabled `/metrics` probes and only over HTTPS; avoid
reusing a broad dashboard session when scoped API tokens are available. Each
metrics origin must exactly match that environment's health/readiness origin
(scheme, hostname, and effective port). The acceptance
window is at least 30 minutes, with at least 30 health samples
per environment and no sample gap over 120 seconds. Duration is capped at 24
hours, sampling at 10,000 observations, and app-probe socket timeout at 30
seconds; redirects are not followed. Each GHCR digest lookup runs in a child
process with a hard wall-clock cap of the configured timeout plus a 0.5-second
cleanup margin, so a server trickling response headers cannot hold the
collector indefinitely. The collector checks each expected GHCR digest at the
start and end of the soak; a missing or changed tag resolution fails closed.
The separate RouterOS sampler also resolves each exact project reference
through GHCR, hashes the manifest bytes against `Docker-Content-Digest`, selects
the Linux image for the configured architecture, and verifies the config blob
digest and ordered layer descriptors. It compares those values in memory with
the RouterOS `image-id`, `layers`, and `/container/layers` read-back, excluding
entries whose RouterOS type is `root-dir`. Only a boolean and verified registry
manifest digest are retained; raw RouterOS IDs and replies are discarded.

RouterOS does not directly report the full OCI manifest digest. MikroTik lists
`image-id` as a string and `/container/layers` names as layer metadata, without
specifying their cryptographic meaning or order. The config-and-layer match is
an empirical runtime-content reconciliation, currently exercised against
RouterOS 7.25.1. It is not a claim that `image-id` is the manifest digest. The
collector reports `router_runtime_digest_verified: true` only after both
environments' runtime config and ordered layers match their independently
verified GHCR manifest, the registry digest is stable across the soak, and the
RouterOS and app windows join successfully. Older evidence formats without
this proof fail closed. Keep the output local or redact it before sharing.
The app-level collector's health, readiness, metrics, and browser-origin HTTP
probes ignore ambient environment and operating-system proxy settings; each
specified endpoint must be reachable directly from the collector. This excludes
one source of substituted responses but does not establish endpoint or container
identity, rule out transparent interception, or verify a Cloudflare-to-origin
handshake. The separate target-binding and deployed ingress gates still apply.

The app-level collector cannot independently prove router CPU/memory/storage,
VPN event latency/freshness, event loss/ordering, API interruption/recovery,
snapshot recovery, rollback, unauthenticated access, or secret-free logs. It
does rehearse SQLite restoration when the required local backup path(s) are
provided. REST/Binary snapshot parity is measured by the separate
RouterOS sampler below. Other listed checks remain real-router/operator
measurements and must be recorded in the input evidence; a successful HTTP
probe is not a substitute.

For repeatable RouterOS resource and container measurements, use the separate
local-only `scripts/collect_routeros_acceptance.py` sampler from a trusted
workstation that can reach both the router's TLS Binary API and private HTTPS
REST service. Every sample reads the same narrowly allowlisted resource,
container, and active-session fields over both transports; it fails acceptance
if either read fails or the normalized snapshots disagree. CPU readings allow
at most a 10 percentage-point difference to account for sequential sampling;
memory and storage percentages allow at most 1 point; active-session counts,
container state, immutable revisions, configured image digests, and sanitized
runtime identity proof must match exactly. On RouterOS 7.25 and later, the
sampler requests `image-id` and the container `layers` list, then reads typed
layer ownership from `/container/layers`. Missing, extra, reordered, malformed,
or unowned image layers fail closed. For a mutable production tag, it resolves
the tag before and after the window and requires the same manifest, config, and
layers. The REST reader uses only HTTPS GET requests to
`/rest/system/resource`, `/rest/container`, `/rest/container/layers`, and
`/rest/ppp/active`, with `.proplist` restrictions, normal certificate
validation, no redirects, a 10-second timeout, and a 1 MiB response limit.
Never enable insecure TLS or expose either API to the Internet. Use a dedicated
read-only RouterOS account with only the `read`, `api`, and `rest-api` policies;
do not grant `write`, `policy`, or `sensitive`.

The sampler reads the RouterOS version from the allowlisted system-resource
response and selects the matching container lifecycle fields: `status` on
RouterOS 7.19 and earlier, and the `running`, `stopped`, `starting`, `stopping`,
and `healthy` flags on RouterOS 7.20 and later. Binary API and HTTPS REST use
the same version rule and shared lifecycle normalizer as the deployment tool.
Missing or malformed versions, unknown lifecycle values, contradictory state
flags, or unhealthy signals fail closed; a transition flag is never treated as
stopped. The collector never retries a failed property query with a broader
record dump.

The deployment and canary-staging REST client also reads only `version` from
`/system/resource`, then requests `.id`, `name`, `remote-image`, and the
version-supported lifecycle fields from `/container` and its selected record.
It does not request environment lists, mounts, healthcheck commands, output,
`image-id`, or layer ownership. Returned container records are projected to
that field allowlist before callers receive them, and healthcheck status is
reduced to `good` or `failed`; the download/extract failure indicator is
normalized to a boolean so it remains a hard failure even with a stale healthy
probe. Reads are capped at 1 MiB and missing, malformed, or unsupported version
responses fail before the container list is queried.
The 7.20+ profile uses the download/extract failure indicator. Its earliest
verified sample in this repository's compatibility evidence is RouterOS
7.20.6; this is an observed support floor, not a claim about the property's
introduction version. A RouterOS community report records the `F` flag on
7.20.6, and the current MikroTik Container manual lists the flag. RouterOS
versions before 7.20 continue to use the legacy `status` profile without this
property.
These read filters reduce data exposed to the local deploy process; they do not
authorize deployment or satisfy canary acceptance.

The sampler accepts Binary API and REST credentials only from process
environment variables, with separate masked password prompts as fallback. Set
the REST URL as a credential-free HTTPS origin (no `/rest` suffix is required).
The output contains CPU, memory, and storage peaks, aggregate active-session
counts, named canary and production health, recognized immutable source
revisions, configured digest observations, sanitized runtime-manifest proof,
and REST-parity sample counts. It omits host, username, session
identities/addresses, IDs, container paths, environment lists, mounts, full
image strings, raw replies, and individual mismatching values. Keep the report
private and join its values with the corresponding deployment records locally.
REST/Binary parity is a snapshot consistency check, not an end-to-end event
latency or reconnect test; it does not replace the app-level collector or
controlled API interruption and rollback exercises.

Example PowerShell setup (enter the password only at the hidden prompt):

```powershell
$env:ROUTEROS_ACCEPTANCE_HOST = '<router DNS name covered by its API TLS certificate>'
$env:ROUTEROS_ACCEPTANCE_USERNAME = '<dedicated read-only API user>'
$env:ROUTEROS_ACCEPTANCE_REST_URL = 'https://<router DNS name covered by its HTTPS certificate>'
$env:ROUTEROS_ACCEPTANCE_REST_USERNAME = '<dedicated read-only REST user>'
python scripts/collect_routeros_acceptance.py `
  --output private-routeros-window.json `
  --canary-revision <full-canary-commit-sha> `
  --canary-digest sha256:<canary-configured-64-hex-digest> `
  --production-revision <full-production-commit-sha> `
  --duration-seconds 1800 --interval-seconds 60
Remove-Item Env:ROUTEROS_ACCEPTANCE_HOST, Env:ROUTEROS_ACCEPTANCE_USERNAME, `
  Env:ROUTEROS_ACCEPTANCE_REST_URL, Env:ROUTEROS_ACCEPTANCE_REST_USERNAME -ErrorAction SilentlyContinue
```

For private CAs, set `ROUTEROS_ACCEPTANCE_CA_FILE` and
`ROUTEROS_ACCEPTANCE_REST_CA_FILE` to their respective trusted PEM files for
the process. The collector fails closed on TLS errors, absent containers,
malformed capacity readings, missing/changed immutable revisions, sample
failures, incomplete windows, or gaps over two minutes. The source revision is
reported only when the container image matches this repository's immutable
ARM64 tag format, and each observation is checked against the expected
canary/production revision supplied on the command line. The canary must use a
digest-pinned image reference matching `--canary-digest`. For a prior production
image that is already digest-pinned, add `--production-digest sha256:<digest>`;
omit that flag only when the prior production image uses an immutable tag
without a digest pin. Each successful sample must retain the expected
configured digest, and the release collector joins that configured reference
to the app deployment record. This verifies the configured reference, not the
router's locally cached or running image digest. It also fails if peak CPU exceeds 80%,
memory exceeds 90%, or storage exceeds 90%.

Each completed report is atomically replaced. If setup or collection fails, the
requested output is replaced with a sanitized `collected: false`,
`passed: false` failure report and the command exits nonzero. This prevents a
prior successful report at the same path from being mistaken for the latest
run.

To join RouterOS CPU/memory/storage and container observations to the app-level
soak automatically, run the RouterOS sampler concurrently with the app
collector, then pass its completed private report using the required
`--routeros-report`:

```powershell
python scripts/collect_release_acceptance.py `
  --input private-release-evidence.json `
  --output private-release-collection.json `
  --routeros-report private-routeros-window.json `
  --redis-recovery-run-id 123456789 `
  --rollback-report private-rollback-rehearsal.json `
  --stream-observer-report private-stream-observation.json `
  --telemetry-acceptance-input private-telemetry-acceptance.ndjson `
  --canary-url https://<private-canary-origin> `
  --production-url https://<private-production-origin> `
  --canary-sqlite-backup private-canary-backup.sqlite3 `
  --canary-metrics-url https://<private-canary-origin> `
  --phase canary-prepromotion
```

The join fails closed unless both reports cover the same 30-minute window
(within one minute), all RouterOS samples succeeded, both named containers
stayed healthy, and their observed immutable source revisions match the app
collector's revision tags. The release evaluator rechecks that joined metadata
and that the resource peaks match the deployment records. The RouterOS report
is read locally and its raw contents are not copied to console output; keep
both input and output files private. This join adds resource/container
evidence only—it does not infer event latency, reconnect, event integrity, or
any other operator-only acceptance result.

### Evidence-gated RouterOS promotion

The installed RouterOS scheduler must use the reviewed stage-only updater from
[`ROUTER_LOCAL_AUTOMATION.md`](ROUTER_LOCAL_AUTOMATION.md); an older updater
that promotes after readiness alone bypasses the full acceptance gate. The
stage-only updater writes a small pending record only after its canary
readiness soak and never changes production. The promotion controller requires
that record to match the collected candidate and the exact production baseline.
It also requires the candidate-bound independent ASVS review and owner risk
decision described in [`SECURITY_PROMOTION_EVIDENCE.md`](SECURITY_PROMOTION_EVIDENCE.md);
the technical acceptance report alone is insufficient.

Set `ROUTEROS_REST_URL`, `ROUTEROS_DEPLOY_USERNAME`, and
`ROUTEROS_DEPLOY_PASSWORD` in the local process environment, plus
`ROUTEROS_REST_CA_PEM` if the router REST certificate uses a private CA. If the
app readiness endpoints use HTTPS with a private CA, set
`VPN_ACCEPTANCE_READY_CA_PEM` separately. Do not put any credential, readiness
URL, router address, or collected evidence in a public issue or repository.
The controller accepts HTTPS or direct private RFC1918 IPv4 HTTP on port 8080
for exact `/readyz` endpoints; it refuses redirects and does not use the public
Cloudflare Access page as readiness evidence.

First run the zero-write gate check from the same trusted local workstation
that can reach the router and private VETH endpoints:

```powershell
python -m scripts.promote_routeros_release `
  --input private-collected-evidence.json `
  --security-review-report private-external-asvs-review.pdf `
  --canary-ready-url http://<private-canary-ip>:8080/readyz `
  --production-ready-url http://<private-production-ip>:8080/readyz `
  --check-only
```

The command re-evaluates the fresh `canary-prepromotion` evidence at the time
of invocation, checks the exact project ARM64 candidate tag, confirms both live
RouterOS image tags and readiness revisions still match the report, and
compares the stage-only pending record. To promote after the read-only check
passes, run the same command without `--check-only`. The controller changes
only the named production container's immutable image/lifecycle, verifies the
candidate `/readyz`, records it as last good, and restores the prior image if
startup, readiness, or journal persistence fails. A failed candidate is
quarantined for the scheduler. It never uploads the report or changes mounts,
environment lists, `/data`, certificates, users, firewall, or OpenVPN policy.
After promotion, run the full `postpromotion` collector and evaluator; the
pre-promotion report does not assert production acceptance.

If a check fails, production must remain on its recorded prior immutable image.
Investigate and collect a new window; do not loosen or edit the report to make
the gate pass.
