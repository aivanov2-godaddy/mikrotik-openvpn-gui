**Current live acceptance checkpoint — 2026-12-03 about 17:09 UTC.** Authenticated Cloudflare-edge checks returned canary `/healthz` `ok` and `/readyz` `ready` at `6c7a695c4d9adc2a164df43323c6c055ca040801`. The canary dashboard's fresh read-only health refresh passed 6/6 checks. Its Add form is the merged basic username/password workflow; no account was created. Production `/healthz` and `/readyz` also responded `ok`/`ready`, but production readiness is still revision `ed0925e589bb328842bbcc94962e6601430d3d67`, and its Add form still requests a separate private-key passphrase. Neither form was submitted. This verifies a current UI/version mismatch, not a successful or failed Add transaction.

The completed 30-minute RouterOS observation ran 15:41:24–16:11:24 UTC with 31 samples: 1 succeeded and 30 failed at the Binary API stage; REST parity passed once and failed 30 times; the maximum sample gap was 60.556 seconds; no active VPN session was observed. The report failed the RouterOS parity, sample-failure, minimum-success, and test-session gates. Its `good` healthcheck category came from the single successful sample and is not soak evidence. The separate current canary dashboard health check is a point check and does not override the failed sampler.

Read-only WinBox inspection showed the production container healthcheck `good`/`HEALTHY`. It did not establish the running OCI digest. The exact deployed manifest identity for the current containers, client-bound Add/download/traffic/Delete/reconnect acceptance, full live-update window, backup/isolated restore, and independent #200 review remain unverified. Keep #1065, #1064, #200, and epic #205 open; do not promote production based on these point checks. Multi-tenancy remains excluded.
# Public roadmap

**Acceptance diagnostics update — 2026-12-03 15:40 UTC.** PR #1070 merged as `74cdf85298fdae80480d296d30adbd602b4ebb55`. The read-only RouterOS acceptance collector now reports aggregate failure-stage counts, fixed-vocabulary error categories, and allowlisted REST parity mismatch fields while excluding raw errors, URLs, credentials, RouterOS replies, and sample-level data. A fresh diagnostic collection window is running against the last verified candidate baselines; its result is pending and does not count as canary acceptance. The previous window had only 1 successful sample out of 31 and observed no VPN session. Keep canary acceptance, issue #200, and production deployment gates open until complete candidate-bound evidence passes.

**Current single-router roadmap checkpoint — 2026-12-03.** PR #1066 merged the simple Add User, direct importable profile-download, and exact-target Delete workflow. PR #1067 corrected Delete review handling for unrelated malformed certificate metadata; PR #1068 added session settlement before deleting users. All three are in current main; the #1068 source commit's required CI and immutable image publisher passed. PR #1058 refreshed the documented Add User recovery evidence and is also in current main. This records merged source and publication only.

A fresh paired, TLS-verified RouterOS Binary API and REST point read returned matching normalized container and resource state. The canary and production both reported healthy lifecycle state and a `good` healthcheck at that sample. This is point-in-time evidence only: neither runtime's full OCI manifest identity was verified, and the sample does not establish a sustained soak, restart recovery, rollback, or candidate acceptance. No disposable VPN client session was observed during the read.

An authenticated production UI recheck around 16:19 UTC still showed the legacy Add form requiring a separate private-key passphrase. The form was closed without submission. Its connection statuses were delayed, and read-only WinBox showed zero PPP active connections. This is direct UI/session-count evidence, not proof of request success or failure; production Add User remains unverified and the health panel's older timestamp is stale.

The deployed basic Add/download/Delete workflow has not completed candidate-bound live acceptance. Keep issue #1065 and security issue #200 open. Required remaining evidence includes a newly downloaded profile importing and passing tunnel traffic, safe Delete with rejected reconnect for the same disposable client, sustained live updates, backup and isolated restore, canary isolation and target-bound readiness, health/soak/rollback, and the independent security/live-session review. Do not claim production completion from source tests, publication, point health, or dashboard history. Production deployment remains gated until canary acceptance passes and the running immutable digest and health are verified. Multi-tenancy remains out of scope.

See [`PRODUCTION_ACCEPTANCE_2026-12-03.md`](PRODUCTION_ACCEPTANCE_2026-12-03.md) for this redacted checkpoint and evidence limits.
**Current Add User candidate and production status — 2026-12-03 04:20 UTC.**
PRs #1066–#1068 are merged, and the immutable ARM64 image for #1068 is published
at `sha256:8eee4888d5834be2a52244b017aed6756ad8c8ee973a2d01f16ff9b92b7c7590`.
A fresh private RouterOS report at 03:36 UTC found the canary configured to that
digest, with matching image-id and healthy state, but the report's overall phase
verification was false. A strict-TLS direct-origin point probe at 03:37 UTC
returned HTTP 200 for canary and production health/readiness; it did not test
Cloudflare edge routing or full release acceptance.

Production remains on the older PR #1057 image, digest
`sha256:35674fb042835e50ed19016602ea4b85b380b36626565cd853e8aa80bd1ae6f3`,
revision `ed0925e589bb328842bbcc94962e6601430d3d67`. The authenticated
production dashboard's cached green health summary became stale when a fresh
read-only refresh failed all six checks and the dashboard session expired.
Therefore the #1066–#1068 Add/Delete workflow is not verified in production and
the user-creation problem is not fixed there yet. Existing production account
presence is not a fresh create test.

Issues #1065 (basic user workflow), #1064 (complete running-image proof), #200
(candidate-bound security/live-session review), and epic #205 remain open.
Production deployment is still behind canary, backup/restore, isolation,
target-bound readiness, client workflow, security, live-update, and rollback
acceptance. The strict running-manifest proof for production remains incomplete.
The December 2 recovery is historical point evidence, not a reliability soak or
formal candidate acceptance; see the [dated recovery record](PRODUCTION_RECOVERY_2026-12-02.md).
The detailed [December 3 production Add User checkpoint](PRODUCTION_ACCEPTANCE_2026-12-03.md)
records current canary and production evidence. The roadmap goal remains active.

## Historical checkpoints

**Add User failure reproduced and corrected in source — 2026-12-02.**
[Issue #1056](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1056)
tracks the authenticated production failure: account and profile creation
completed, then a lost download response raised `BrokenPipeError` and caused
compensating account deletion. A rendered regression also reproduced the
trigger on current main: the live user-list change reloaded the page while
the create/download request was still pending. Automatic list synchronization
now waits for open workflows to finish while live counters, sessions, graphs,
and router metrics continue updating. Profile delivery runs after the
provisioning commit boundary; an interrupted response records separate delivery
uncertainty and preserves the committed account, certificate, and metadata.
Regressions cover disconnected and partial downloads, unavailable delivery
auditing, duplicate prevention, and live user discovery during creation. This
source change is not production deployment or canary acceptance; the immutable
image, canary, backup, isolation, readiness, security, and rollback gates still
apply.

**Historical Add User production status — 2026-12-02 11:45 UTC.** Main is `7a319398fe42ba8d1bebd1f7547659576cba6dc0` after docs-only PR #1054; application source matches `4bacf51aab61c6aa855738a6ffcf0c406a35a2cd`. PRs #1003, #1024 and #1030 are merged. Focused Python server tests passed 2/2; user-provisioning Playwright suites passed 63/63 across desktop, tablet and mobile; JavaScript syntax, repository secret scan and diff checks passed. Successful Publisher run #46836152500 built the ARM64 candidate at `sha256:a2bf45ca84145c8a7021a5de8f57f40d923b4982b9bb0b583bff54204cd89f55`. This is publication, not deployment. Fresh read-only WinBox showed production healthy but still configured to the older `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7` tag; the terminal readiness history reported that same revision, and RouterOS image-id is not an OCI digest. Canary is stopped. Separate canary networking/environment/mount configuration was observed, but this is partial isolation evidence only. No router configuration or VPN account changed. At this checkpoint, Add User had not yet been verified live; the later 19:20 UTC recovery is recorded above. Staging and promotion remain blocked by backup/restore #1049, isolation #1019, readiness #1017, healthcheck #927, security #200, and remaining canary acceptance. The stage controller in this change rechecks backup evidence at the first write boundary; no trusted backup producer or isolated restore proof exists, so the gate stays fail-closed.

**Previous published candidate at that checkpoint — PR #1053 — 2026-12-02.** At the time, PR #1053 was the latest published candidate, built from `4bacf51aab61c6aa855738a6ffcf0c406a35a2cd` with ARM64 digest `sha256:a2bf45ca84145c8a7021a5de8f57f40d923b4982b9bb0b583bff54204cd89f55`. Main `4bacf51aab61c6aa855738a6ffcf0c406a35a2cd` passed post-merge CI #46836152410 and CodeQL #46836152409. Publisher #46836152500 succeeded, and the `routeros-stable` manifest bound that commit to ARM64 digest `sha256:a2bf45ca84145c8a7021a5de8f57f40d923b4982b9bb0b583bff54204cd89f55`. The candidate includes Add User fixes #1003, #1024 and #1030. Publication was not staging, canary acceptance, or production deployment. At that checkpoint, production still ran the older tag, the canary remained stopped, and no running OCI digest was verified. Trusted backup and isolated restore (#1049), canary isolation (#1019), target-bound readiness (#1017), canary health/soak/rollback (#927), security and live-session review (#200), and updater staging/rollback (#785) remain release gates. Multi-tenancy remains out of scope.


**Fresh RouterOS state — 2026-12-02 03:39 UTC.** A read-only WinBox command on the RB5009 showed production healthy, canary stopped, and Redis running. The production and canary root-directory values were distinct. This single property does not prove complete storage or network isolation, referenced dependency isolation, stable target identity, or absence of concurrent configuration changes; issue #1019 remains open and the canary stays stopped. Unauthenticated TLS-verified GETs to public `/healthz` and `/readyz` at 03:05 UTC returned HTTP 302 to Cloudflare Access, not app readiness. No RouterOS setting changed and no Add User request was tested.

**Latest machine-readable image snapshot — 2026-12-02 02:38 UTC.** Main is `abe82ac0b80cbf0fb4aec7ba8d42a8e65ff612be`; post-merge CI [#46794729999](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46794729999) passed. The latest published candidate is the PR #1046 image built from `2f96b78d11afb43aa133cf93d6085e71f4ce7605`, with ARM64 digest `sha256:f4d7a0a61f65c5da5514dff497fd20a291b36c6a98fe8d29a7680fbb8aff7653`. A TLS-verified read-only RouterOS snapshot found production running the older tag-only revision `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7`; canary was stopped on the prior PR #894 revision `84a3148de713abe49be0c7be8f21caa652b68dd9`. Running OCI digests were not verified and neither container was configured to the candidate. The snapshot covered resource/container state only; it did not probe app readiness or Add User. Canary acceptance #927, trusted-backup recovery #1049, isolation, target-bound readiness, security, and rollback gates remain open. No RouterOS change, user creation, canary stage, or production deployment occurred.

**Current tracking update — 2026-12-02 01:41 UTC.** PR #1048 merged as `100d2ebd3a729e58e140fcafe84fb799d8f74d0b` after all required checks passed, including the rendered browser/accessibility regression. The change reconciles documentation only and does not publish an application image. Post-merge main CI run [#46788803374](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46788803374) was still in progress when this note was written; it was later verified successful. Main CI after PR #1050, run [#46794729999](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46794729999), also completed successfully. Issue #1016 remains closed by the owner, but its backup acceptance criteria were not satisfied by disabling the retired unsafe helper. Follow-up issue [#1049](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1049) now tracks a verifiable RouterOS backup producer, independent artifact verification, recoverable key custody, and isolated restore evidence. This documentation update is not deployment or acceptance evidence.

**Post-merge CI verification — 2026-12-02 01:56 UTC.** Main CI run [#46788803374](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46788803374) completed successfully for merge commit `100d2ebd3a729e58e140fcafe84fb799d8f74d0b`. This was a documentation-only change; no container publication or RouterOS deployment was triggered. There was no new RouterOS read-back in this check.

**Earlier deployment checkpoint — 2026-12-02 01:16 UTC.** Main was `87fe9d5f51e1e9e9cf0d753712d1897be2e71e4e`, merged from PR #1047. The source diff from its published parent `2f96b78d11afb43aa133cf93d6085e71f4ce7605` contains documentation, the retired backup-helper example, and its contract test; it does not change application runtime code. The latest published Add User candidate therefore remains the `routeros-stable` ARM64 image built from `2f96b78d11afb43aa133cf93d6085e71f4ce7605`, digest `sha256:f4d7a0a61f65c5da5514dff497fd20a291b36c6a98fe8d29a7680fbb8aff7653`. PRs #1003, #1024 and #1030 are included and their required checks passed. Publication and source tests do not verify live RouterOS user creation.

A read-only WinBox screen at about 01:13 UTC showed the production container healthy, the canary stopped, and Redis running. The visible table did not establish either dashboard container's revision or running OCI digest. The latest machine-readable RouterOS identity sample remains the 2026-12-01 21:03 UTC read: production had an older tag-only revision with no running digest verified, and the canary was stopped. An unauthenticated external GET to each of `/healthz` and `/readyz` at 01:11 UTC returned HTTP 302 to Cloudflare Access; this is an access challenge, not an application readiness result. Post-merge CI #46784608823 was still running its rendered browser/accessibility job at this checkpoint. No current production digest, readiness, or Add User success is claimed.

GitHub issue #1016 is closed by the repository owner at 01:07:07 UTC, shortly after PR #1047 merged. That PR removes the retired unsafe backup-helper body and keeps the example fail-closed; it does not provide a safe backup producer, trusted artifact verifier, recoverable key custody, or production restore proof. Follow-up issue #1049 tracks those remaining backup gates. Canary acceptance (#927), target-bound readiness (#1017), isolation (#1019), scoped TLS ingress (#1009), security/live-session acceptance (#200), trusted backup (#1049), and rollback remain open. No RouterOS mutation, account creation, canary stage, or production deployment occurred. Multi-tenancy remains out of scope.

**Earlier publication checkpoint — 2026-12-02 00:37 UTC.** Main was `2f96b78d11afb43aa133cf93d6085e71f4ce7605`. Publisher run [#46773359749](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46773359749) completed successfully, and its `routeros-stable` manifest was read back from GitHub Release. The manifest binds that source commit to immutable Linux ARM64 digest `sha256:f4d7a0a61f65c5da5514dff497fd20a291b36c6a98fe8d29a7680fbb8aff7653` and AMD64 digest `sha256:dcb9d52ec25cdad75c11514b67f9cbaf62d7bad3b56f49aa61fca1a29c530793`. These fixes include the merged Add User changes from #1003, #1024 and #1030, but publication does not prove that the router runs this image or that production Add User succeeds. The latest retained RouterOS readback is from 2026-12-01 21:03 UTC: production was tag-configured on revision `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7` with no running digest verified; canary was stopped on revision `84a3148de713abe49be0c7be8f21caa652b68dd9`. No fresher RouterOS state was collected for that checkpoint, so Add User remained unverified in production. No RouterOS mutation, account creation, canary stage, or production deployment occurred. Issue #1016 was still open at that checkpoint; it was subsequently closed by the repository owner. The removal of the retired unsafe backup-script body did not provide a safe producer, trusted verifier, or production restore evidence. Canary acceptance, trusted backup, target-bound readiness (#1017), isolation (#1019), security (#200), TLS ingress (#1009), rollback and live acceptance gates remained open. Multi-tenancy remained out of scope.

**Historical external Add User checkpoint — 2026-12-01 22:29 UTC.** After Cloudflare Access authentication, read-only external GETs returned HTTP 200: /healthz returned {"status":"ok"} and /readyz returned ready at revision 8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7. The dashboard then showed its separate RouterOS sign-in page. No RouterOS management credential was entered and no Add User request was submitted. This proves the dashboard path and origin TLS handshake worked at this sample; it does not verify a running OCI digest or a user-creation operation. Main is 36bd17706983515aeca10117c407b7acd82bca71; the latest published application image remains source 945dded773c572e10b0810b2eb718d26f1aa8f0a, ARM64 digest sha256:88b7f7e03ee78bc613b899e336c8e8e9a1f25f0d7cb8cc7b4a859a8fa6e62ab8, which includes the merged Add User fixes in #1003, #1024 and #1030. The externally reported production revision predates those fixes, so Add User is not verified fixed in production. Focused Python checks passed 3/3 and the desktop/tablet/mobile browser suites passed 63/63. The canary remains unavailable for acceptance; trusted-backup, exact isolation, target-bound readiness, security, canary and rollback gates remain open. The supplied NPM host list did not include vpn.wanted.sx; no NPM change was made, and the earlier TCP/443 snapshot is not treated as evidence that NPM serves this VPN hostname. No RouterOS mutation, account creation, container stage or production deployment occurred.

**Latest published candidate and Add User release update — 2026-12-01 21:03 UTC.** Main `945dded773c572e10b0810b2eb718d26f1aa8f0a` includes the user-creation verification and review safeguards from PRs #1003, #1024 and #1030, plus #1041's RouterOS Binary duplicate-field rejection. Main CI #46731217147, CodeQL #46731214956, and publisher #46731217247 passed. The published stable manifest identifies ARM64 digest `sha256:88b7f7e03ee78bc613b899e336c8e8e9a1f25f0d7cb8cc7b4a859a8fa6e62ab8` and AMD64 digest `sha256:43f23477356e8f12b95b6a40d0473d23106132d9941d22c49f2c8131b2eca36e`; detached provenance and SPDX attestations verified. Focused API tests passed 2/2 and the Add User initialization and response browser suites passed 63/63 across desktop, tablet and mobile. This is source and publication evidence, not proof of production operation. A fresh TLS-verified, GET-only RouterOS read at 21:03 UTC reports production running on revision `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7`, tag-configured rather than digest-pinned; WinBox also showed it healthy. The stopped canary remains on revision `84a3148de713abe49be0c7be8f21caa652b68dd9`, configured digest-pinned. Neither running registry digest is verified. A separate workstation probe could not reach production's private readiness endpoint (`URLError`), so no fresh direct readiness result is claimed. The current WinBox container table shows distinct production/canary root-directory entries, but the canary is stopped and issue #1019 isolation acceptance remains incomplete. Earlier unauthenticated public requests returned Cloudflare Access HTTP 302; they did not test the authenticated origin. Trusted backup, target-bound readiness, isolation, candidate healthcheck, rollback and #200 acceptance gates remain open. No router mutation, account creation, canary staging, or production deployment is claimed. Issues #927, #1009, #200, #1016, #1017, #1019 and epic #205 remain open. Multi-tenancy remains out of scope.

**Published candidate — 2026-12-01.** PR #1035 merged as `fe322fff22f3600553518b0ac0b1bd75e860d8c1`; post-merge CI #46686923961, CodeQL #46686923429, and publisher #46686923941 passed. The stable manifest and independent GHCR resolution agree on ARM64 digest `sha256:231ac0a96b60d31589271728ddab6b48d6332ca5cdfc417b790b5a5bd1d64b96`; its ARM64 SBOM lists Alpine `libcrypto3` and `libssl3` `3.5.9-r2`. The read-only isolation diagnostic is repository tooling and does not prove isolation or authorize writes. Publication does not establish staging, canary acceptance, a running digest, or production deployment. Isolation, trusted backup, target-bound readiness, security and acceptance gates remain open.

**Previous published candidate — 2026-12-01.** PR #1034 merged as `a2c79d5319d667641df1a38fe52b565668cff691` after required checks passed. Publisher #46671771288 succeeded; its stable manifest and independent GHCR resolution agree on ARM64 digest `sha256:9e570a73301955bde61ea620672b97d83332826d0aa6be1b966ce84d0ae1b831`. The ARM64 SBOM records Alpine `libcrypto3` and `libssl3` `3.5.9-r2`; the earlier #1030 SBOMs listed `3.5.9-r0`, for which a later scan reported CVE-2026-124709. Package presence does not establish exposure to the affected QUIC-server behavior. CodeQL #46671770655 passed; main CI #46671771378 was cancelled during its browser job, while the publisher's separate browser verification passed. This is publication evidence only: staging, canary acceptance, running-digest verification, and production deployment remain unverified. Isolation, trusted backup, target-bound readiness, security and acceptance gates remain open.

**Previous published candidate — 2026-12-01.** PR #1030 merged as `13949acb135d541b5e499ba966d703147256b76c` after required checks passed. Publisher #46652485690, main CI #46652484684 and Push on main #46652484609 succeeded. The stable manifest and independent GHCR resolution agree on ARM64 digest `sha256:f885f18bee55813242982dcb944a79ce893dcd2eb3cff2bf66777b2a092cb9df`. This is publication evidence only: staging, canary acceptance, running-digest verification, and production deployment are unverified. The original production user-creation failure remains unexplained. Isolation, trusted backup, target-bound readiness, security and acceptance gates remain open.

**Earlier published candidate and open gates — 2026-12-01 11:26 UTC.** PR #1024 merged as `377ed844b8ae63ffe3b2b8583280613697ca2c5f` after its required checks passed. Post-merge CI #46630867437 and CodeQL #46630866619 passed. Publisher #46630867148 succeeded; the stable manifest and independent registry resolver agree on the Linux ARM64 digest `sha256:5a5c7e89b24e0c41e1d6bb1f3f12f28f3b8b977d790dac944071ff15f4d42dd3`. This is publication evidence only: staging, canary acceptance, running-digest verification, and production deployment of this image are not verified. The cause and resolution of the original production user-creation failure are also unverified.

PR #1020 temporarily fails closed for managed staging, recovery, and promotion until isolation is verified. PR #1021 adds an opt-in no-overwrite SQLite backup mode, which does not establish a safe RouterOS backup or its recovery evidence. PR #1022 disables ambient proxies for controller readiness probes without proving target identity. PR #1023 scans bounded security-evidence comments repeatedly without claiming an atomic snapshot, independent review, or owner risk decision. PR #1024 addresses locally reproduced user-creation review labels and uncertain response handling; issue #1025 closed for those local UI defects. PR #1026 merged as `55382bfa931ca463df51fbc179ce88f041158ba2` after its PR checks passed; it disables ambient proxies for acceptance collector probes without proving target identity. It is not included in the PR #1024 image.

Issues #200, #785, #927, #1009, #1016, #1017, #1019, and epic #205 remain open. Independent scoped security review, the owner's risk decision, safe backup and recovery evidence, isolation and target-bound readiness, candidate-bound live acceptance, and the production promotion gates remain outstanding. Multi-tenancy remains out of scope.


**Security evidence correction — 2026-12-01.** The previous #200 comment loader
requested descending order, but a fresh GitHub API read returned the first page
in ascending order. Earlier claims that its samples were the latest 100 comments
and established absence across the issue are not verified. The external review
and owner risk decision remain unverified; this correction is not acceptance.


**Earlier published candidate and RouterOS gates — 2026-12-01.** PR #1015 merged as `0f136d14dcec6e7e45f43e4dcd1472d125087512`, preserving the shared client-IP authentication failure budget across successful logins and reauthentication. Required PR checks, post-merge CI #46603187139 and CodeQL #46603186880 passed. Publisher #46603186932 built, scanned, published, and smoke-tested the image; the stable manifest and independent GHCR resolver agree on the Linux ARM64 digest `sha256:618fc4329260bd85de6a03df5f3cab49e3f99113651323d7f8f6b4f0a98523ea`. This is publication evidence, not RouterOS staging or acceptance. A later read-only partial recovery snapshot matched the production runtime config and layers to the older PR #788 manifest `sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c`; its configured reference remained tag-only. Canary remained stopped on the older PR #894 pinned image. Router-local production health and readiness returned HTTP 200, with readiness matching the PR #788 revision; an independently certificate-verified production-origin proxy point check also returned healthy and ready. These point checks do not establish an authenticated Cloudflare edge-to-origin handshake, canary health, a soak, or candidate acceptance. The expected encrypted backup receipt was missing or ambiguous to the inventory identity, whose exhaustive visibility was not established. A fresh full recovery `--check-only` was not performed. Issue #785 has been reopened; #927, #1009, #200, #1016, #1017, and epic #205 remain open. No RouterOS configuration, account, container, password, or deployment changed during these checks. Multi-tenancy remains out of scope.

**Correction and later readback — 2026-12-01 07:14 UTC.** Earlier checkpoint text incorrectly attributed the configured production image to PR #1000. The retained 04:47 UTC Binary API report instead recorded PR #788 revision `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7`. Fresh TLS-verified read-only REST at 07:14:00 UTC and Binary API at 07:14:54 UTC each reported production running with that configured tag-only revision and the canary stopped on the PR #894 pinned image. REST classified the production healthcheck as good and the canary healthcheck as unavailable. These bounded snapshots did not verify either running OCI digest; they do not establish full acceptance parity or a successful canary. The exact production revision at the separate 05:35 read cannot be independently established from a retained snapshot. No RouterOS writes occurred during these two later reads.

The goal is a polished, reliable, and secure self-hosted OpenVPN management GUI
for MikroTik RouterOS. The product is single-project/single-router; **multi-
tenant architecture is explicitly out of scope**.

This public roadmap tracks merged product work and a redacted summary of
remaining acceptance gates. It contains no router addresses or names,
user/session data, private origins, credentials, or raw operational logs.
Detailed operational records remain operator-controlled.

**Previous verified implementation and RouterOS gates — 2026-12-01 05:35–05:47 UTC.** PR #1012 merged at 05:21:19 UTC as `b36fe7e927def18b40cfaded7da5558fd5c835f9`; post-merge CI #46582342622 and CodeQL #46582341880 passed. It is documentation-only and did not publish an application image. At that checkpoint, the latest published application image was PR #1003, ARM64 digest `sha256:63a9379650c5fa325ed2c5a4006a8b35b5d01b6e150bd1281bd4f57fabdb83f2`; seven focused user-creation tests passed locally, but the live fix is not verified because this image is not configured on either container. A TLS-verified read-only RouterOS Binary API snapshot at 05:35:29 UTC reports production running with a good RouterOS healthcheck and a tag-only configured image; its exact configured revision at that earlier timestamp cannot be independently established from a retained snapshot; the running OCI digest is unverified. The canary is stopped on the older PR #894 pinned digest `sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581` with healthcheck unavailable. The count-only active-session result was zero. A 05:44 UTC read-only runtime-to-GHCR reconciliation still did not verify production's running digest; the REST reader returned sanitized `URLError`, so REST/Binary parity, backup-receipt validation, and the canary check-only preflight remain incomplete. No RouterOS write, image stage, restart, rollback, account change, password rotation, or production deployment occurred. Keep #927, #1009, #200, and epic #205 open until canary, origin, and candidate-bound acceptance gates pass; multi-tenancy remains out of scope.

**Previous verified implementation and RouterOS gates — 2026-12-01 04:27–04:33 UTC.** PR #1010 merged at 04:27:45 UTC as `60075c43fc0ca37b0d3d130c660d4a7ca2ccf75b`. All required PR checks passed; post-merge CI #46575904441 and CodeQL #46575904272 also passed. It improves least-privilege recovery tooling: `--check-only` uses the existing read-only inventory identity for REST and Binary API reads, while `--apply` still requires distinct deployment and inventory identities. This is code and test evidence only; PR #1010 did not change the application runtime or publish an image. At that checkpoint, the latest published application image was PR #1003's ARM64 digest `sha256:63a9379650c5fa325ed2c5a4006a8b35b5d01b6e150bd1281bd4f57fabdb83f2`; the last paired RouterOS readback at 03:40 UTC found production on an older image and the canary stopped, with #1003 not staged. A fresh TLS-verified read-only production private-readiness probe around 04:30 UTC returned sanitized `URLError` at the app-probe phase, so readiness remains unverified from this collector. An authenticated dashboard page loaded, while an unauthenticated public `/healthz` request returned Cloudflare Access HTTP 302; neither verifies a running application revision. No RouterOS change or production deployment occurred. Keep #927, #200, and epic #205 open until candidate-bound live acceptance passes; multi-tenancy remains out of scope.

**Previous published image checkpoint — 2026-11-30 23:38–23:55 UTC.** PR #1003 merged at 23:38:58 UTC as squash commit `1016d3e908d51068ff1feff42235b95e93b3ffaa`; it closes issue #1002 and adds exact RouterOS user read-back verification plus browser profile-response type checks. All required PR checks passed. Post-merge main CI #46538485695 and CodeQL #46538485257 passed. Publisher run #46538486102 passed its source validation, browser tests, ARM64/AMD64 builds and scans, image publication, ARM64 runtime smoke test, and stable-manifest publication. Its ARM64 candidate is `ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-1016d3e908d51068ff1feff42235b95e93b3ffaa-arm64@sha256:63a9379650c5fa325ed2c5a4006a8b35b5d01b6e150bd1281bd4f57fabdb83f2`. The release asset and an independent GHCR resolver agree on that digest and confirm `linux/arm64` and the exec-form local `/readyz` healthcheck profile. This is publication and smoke-test evidence, not RouterOS deployment evidence.

**Previous mainline checkpoint — 2026-12-01 01:26–01:38 UTC.** PR #1005 merged documentation-only at `11f32c522d5f49f886c97e2ec83f29c70fb24f60`. Post-merge main CI #46553301628 and CodeQL #46553300909 passed; the merge did not publish a new runtime image. At that checkpoint, PR #1003 was the latest published application image: the ARM64 digest `sha256:63a9379650c5fa325ed2c5a4006a8b35b5d01b6e150bd1281bd4f57fabdb83f2`, which contains the RouterOS user-creation verification and browser profile-response validation fix. A read-only authenticated browser view at 00:39 UTC loaded the dashboard and showed one VPN user and zero active sessions; the page did not expose its application revision. No live user-creation request was made, so production behavior for the fix is unverified. Issues #188–#199 and #201–#204 are closed; #200 and epic #205 remain open. At that checkpoint, supporting issue #785 was closed and #927 remained open; #785 has since been reopened.

**Fresh RouterOS read-back and check-only canary recovery preflight — 2026-12-01 01:38–02:08 UTC.** A TLS-verified read-only snapshot at 01:38 UTC reported the canary configured with PR #894's pinned digest `sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581`; its normalized healthy value was false, but its healthcheck category was unavailable. The production container was reported healthy with a good healthcheck, but both running OCI digests remain unverified; production is configured by a revision tag without a digest. The read-only recovery check at 02:00 UTC resolved that configured production tag to revision `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7` and registry digest `sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c`, which is not running-digest evidence. Recovery stopped at `baseline / canary_not_explicitly_unhealthy`; fresh private `/healthz` and `/readyz` probes again returned `URLError` from the collector host. A bounded RouterOS container-log query matched zero records and retained no raw lines. The check-only recovery confirms no RouterOS write could have started; no image was staged and production was not changed. The PR #1003 image is published but not verified on RouterOS. The authenticated dashboard was reachable in the browser snapshot, but that does not verify its running image revision or the public Cloudflare origin for all clients. Keep #200, #927, and #205 open until their candidate-bound acceptance gates pass.

**Paired API state classification — 2026-12-01 02:08 UTC.** A fresh read-only comparison classified the canary as stopped in both RouterOS REST and Binary API, with healthcheck status unavailable in both. Production was running with a good healthcheck in both. This explains the 02:00 canary_not_explicitly_unhealthy preflight block: the canary is stopped, not an independently confirmed unhealthy healthcheck baseline. No RouterOS settings were changed.

**Stopped-canary recovery extension merged — 2026-12-01 03:09 UTC.** PR #1007 merged as `aeced8293534074b652dfcdc4609eac2ad3d4074` after all required PR checks passed, including Python 3.13/3.14, repository pre-commit, rendered browser/accessibility, CodeQL, dependency audit, secret scan, Redis integration, and ARM64 build/runtime smoke. The recovery controller now recognizes exactly two paired baselines: REST and Binary API both report unhealthy with a failed healthcheck, or both report stopped with only an unavailable healthcheck. It repeats that check immediately before the first write, skips a redundant stop for an already-stopped canary, and retains fixed-canary targeting plus existing production identity/health/readiness, backup, drift, post-write, and no-automatic-rollback safeguards. The merge did not publish an application image or change RouterOS. Post-merge main CI #46566483471 was still running when recorded; post-merge CodeQL #46566482873 passed. No RouterOS read or write followed the 02:08 classification, so the current live state and stop cause remain unverified. Issue #927 stays open pending live recovery and canary acceptance; #200 and epic #205 also remain open. At that checkpoint, PR #1003 was the latest published application image and was not verified running on RouterOS.

**Previous RouterOS read-back and check-only canary recovery preflight — 2026-12-01 00:17–00:44 UTC.** A TLS-verified read-only snapshot at 00:17 found the canary configured with PR #894's pinned digest `sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581`; RouterOS reported its lifecycle unhealthy, but the running registry digest was not verified. Production was reported healthy with a good healthcheck, but its running digest was not verified. A later check-only read resolved the production configured revision to `8c3a46df3a7e0e8b0dac9e5ed7a979aa06e855f7` and the registry tag to `sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c`; this does not verify the running digest. The repository recovery preflight stopped at `baseline / canary_not_explicitly_unhealthy` because the required matching explicit unhealthy state was not established. Direct private `/healthz` and `/readyz` probes returned no HTTP status from the collector host (`URLError`). No RouterOS write was attempted, no image was staged, and production was not changed. The new #1003 image remains publication evidence only; it is not verified on RouterOS. RouterOS health does not verify the public TLS origin; the owner-reported Cloudflare 525 was not tested by those point reads. Issue #1002 is closed; #200, #927, and epic #205 remain open.

**Canary health-gate review — 2026-11-14.** The current stage controller rejects a canary that RouterOS reports unhealthy, before its backup and pre-write checks. It requires a healthy baseline, immutable canary image, matching readiness, and a current encrypted backup receipt; regression coverage verifies that an unhealthy baseline causes no RouterOS calls or backup receipt. Deployment docs explicitly say staging is not a repair path for an unhealthy canary. The repository's operator-reviewed rollback helper is production-only and requires an established last-good/previous-good journal; it does not restore a canary baseline. The generic one-container deploy controller can automatically restore the exact prior image after failure, but it does not establish that the prior canary was healthy or prove production unchanged; it is not an approved substitute for the guarded stage path. Main has no reviewed canary-baseline recovery path. Any recovery must be a separate canary-only controller with fresh production runtime identity/health evidence, an immutable input digest, backup and state-drift checks, production-unchanged verification, and failure-path tests. The official [RouterOS Container manual](https://manual.mikrotik.com/docs/containers/) documents healthcheck status and per-container healthcheck commands, but does not identify this RouterOS 7.25.1 fault. No healthcheck override or RouterOS change was made. Keep #927 open until that recovery establishes a healthy canary rollback baseline and the exact candidate passes RouterOS health/readiness checks.

**Canary baseline recovery implementation — 2026-11-30.** PR #1000 adds a separate fixed-canary recovery controller with explicit `--check-only` / `--apply` modes. It verifies the current production candidate by immutable GHCR manifest, RouterOS runtime config and ordered layers, explicit good healthcheck, and readiness; validates the encrypted backup receipt; repeats state checks immediately before a write; refuses recovery unless REST and Binary API both report the canary explicitly unhealthy with a failed healthcheck; and confirms production did not change. Recovery has no automatic rollback to the unhealthy canary. Fifteen focused unit tests pass locally for check-only, fixed-target writes, unhealthy-state guards, failed healthcheck, digest/runtime mismatches, state drift, and sanitized diagnostics. PR #1000 merged at 19:39:24 UTC as `8c2c1060fdbb537ae9365283066dec517f50dfa2`; all required PR checks passed, and post-merge `CI` and `Push on main` workflows passed. The post-merge ARM64 build ran without publishing an image. This is source/test evidence only: PR #1000 made no RouterOS write, target-candidate readback, or image publication; the RouterOS fault's root cause remains unknown, and #927 stays open pending live canary recovery/acceptance.

**GitHub issue-status reconciliation — 2026-11-30.** At that checkpoint GitHub showed #188–#199, #201–#204, and #785 closed; #200, #927, and epic #205 remain open. This records issue status only: #200's candidate-bound security/live-session evidence and #927's RouterOS healthcheck recovery/acceptance remain unverified. Older dated checkpoints below preserve their historical state and must not be read as current status.

**Previous mainline checkpoint — 2026-11-14 10:34–10:44 UTC.** PR #994 merged at 10:34:10 UTC as `c799aefc08d0d3594a494f9ca69ee423d07bd680`. Its required checks passed; post-merge main CI #43585904963 completed successfully at 10:44:40 UTC, and CodeQL #43585904644 completed successfully at 10:36:07 UTC. PR #994 changed documentation only and did not publish or deploy an image.

**Latest verified RouterOS runtime/readiness checkpoint — 2026-11-14 10:08–10:10 UTC.** A current registry-config read classifies PR #981's image healthcheck as exec-form wget; the profile is not yet verified on RouterOS.

At 10:08:52 UTC, a TLS-verified read-only RouterOS REST/OCI reconciliation matched both runtime layer identities to GHCR manifests. The canary is still running the old PR #894 image, its RouterOS lifecycle is unhealthy, and its verified healthcheck profile is the legacy shell/timeout/wget readiness probe. Production's running manifest identity is verified and RouterOS reports it healthy with a good healthcheck, while its configured reference remains tag-only. Neither container is running PR #981. The read returned zero active OpenVPN sessions and retained no identifiers.

At 10:10:37 UTC, bounded direct private app probes returned HTTP 200 for canary /healthz and /readyz; /readyz was ready at the old PR #894 revision. Direct production probes from this collection host returned no HTTP status, so production app readiness from this host remains unverified. These are point reads, not a soak, candidate acceptance, rollback rehearsal, or production deployment. The likely healthcheck-path mismatch remains a hypothesis; the faulting process/root cause is not established. PR #981 remains unstaged, the unhealthy canary still fails the guarded staging gate, and production promotion remains closed. Issues #927, #200, and epic #205 remain open. No RouterOS state changed and no production deployment is verified. Multi-tenancy remains excluded.

**Later RouterOS point read — 2026-11-14 11:07:03 UTC.** A TLS-verified, read-only Binary API snapshot found the canary still configured for PR #894, digest-pinned, with unhealthy lifecycle and healthcheck categories `failed`, `resource_unavailable`, `segmentation_fault`, and `timeout`. Production's configured reference remains tag-only and is not PR #981; RouterOS reported healthy lifecycle and `good` healthcheck. The count-only aggregate query returned one active OpenVPN session without retaining an identity. CPU, memory, and storage usage were in the low bands. This point read did not reconcile runtime OCI layer identities or probe app readiness, so it does not refresh the 10:08–10:10 runtime-digest/readiness evidence or identify the connected client. It is not a soak, candidate acceptance, or rollback rehearsal. The canary remains blocked at the health gate; no RouterOS state changed and no deployment is verified.

**Previous mainline and RouterOS point-read — 2026-11-14 09:09–09:29 UTC.** PR #992 merged documentation-only at `463bdf126815ac8434fa96869da03f5e2a314a91`; post-merge main CI #43579262675 and CodeQL #43579262911 both passed (main CI completed at 09:19:16 UTC). PR #981 remains the latest published immutable image candidate (source `47dc999e84a33540451ad85e1e217c7c2a89cd03`, ARM64 digest `sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b`). PR #992 did not publish an image.

At 09:09:31 UTC, a TLS-verified read-only healthcheck classification reported the canary status as `failed` / `segmentation_fault`; there was no container-specific override, and the default command matched the reviewed legacy readiness-check shape. At 09:11:46 UTC, separate bounded private GETs returned HTTP 200 for `/healthz` and `/readyz`, with readiness `ready` at the old PR #894 revision. A 09:12:12 UTC Binary API snapshot found the canary on its pinned PR #894 image and unhealthy, with production running on a tag-only reference; that snapshot did not verify running digests.

A later paired, TLS-verified Binary API/REST point snapshot at 09:22:14 UTC had matching normalized results and verified both running manifest identities against GHCR descriptors in memory. The canary is running PR #894 digest `sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581`; RouterOS reports it unhealthy with healthcheck categories `failed`, `resource_unavailable`, `segmentation_fault`, and `timeout`. Production is running digest `sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c`, with healthy lifecycle and `good` healthcheck category, but its configured reference remains tag-only. The paired snapshot counted zero active OpenVPN sessions without retaining identifiers. Neither runtime is PR #981. These point reads are not a soak, healthy canary rollback baseline, candidate acceptance, or production deployment. The unhealthy canary blocks guarded staging. Issues #927, #200, and epic #205 remain open; client-bound acceptance, recovery evidence, independent security review, and the owner-risk decision remain incomplete. No RouterOS setting changed and no production deployment is verified. Multi-tenancy remains excluded.

A separate count-only read at 09:18:28 UTC also found zero active OpenVPN sessions and retained no identifiers. Client-dependent acceptance is deferred until a disposable test session is active; independent work continues.

A bounded TLS-verified RouterOS container-topic log query at 09:25:36 UTC returned zero records. No raw log text was retained. This empty filtered query does not explain the healthcheck failure or prove that no fault occurred.

At 09:29:03 UTC, separate bounded direct private production `/healthz` and `/readyz` probes from this collection host returned status `0`. Application readiness is unverified from this host; this does not change RouterOS's healthy lifecycle and `good` healthcheck point result. Production therefore is not established as an application-ready canary rollback baseline.

**Fresh mainline and updater-source checkpoint — 2026-11-14 08:45 UTC.** GitHub `main` is `85be55f02505726b81f4a51ee0298a76bb894ddd` after PR #991. Its required checks passed; post-merge main CI #43576344515 passed at 08:41:44 UTC and CodeQL #43576344517 passed. PR #991 was documentation-only. PR #981 remains the latest published immutable image candidate: source `47dc999e84a33540451ad85e1e217c7c2a89cd03`, ARM64 digest `sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b`. Publication is not RouterOS acceptance.

At 08:45 UTC, a TLS-verified read-only inventory and private source export collected five RouterOS script sources and three scheduler entries. The two enabled direct name bindings resolve to one listed source; one disabled script-ID candidate resolves to another; no target was opaque. The source hashes and scheduler classifications match the 06:34 UTC inventory. No source exactly matches the reviewed repository template, and all five lack its canary restore-verification function and call site. A bounded local structural review found unverified container-update and file-cleanup behavior. Raw source and event text remain in the operator-controlled private directory; this comparison is not a safety approval or execution-history check. No updater was executed during this read.

This updater inventory did not refresh container, session, digest, or production-readiness state. The latest documented runtime read remains the 08:18 UTC checkpoint below: the canary was unhealthy on PR #894, production had a healthy lifecycle on a mutable reference, and neither was running PR #981. No candidate was staged. Issues #927, #200, and epic #205 remain open; #785 is closed as an implementation tracker, with updater and rollback follow-up still under #205. Issues #188–#199 and #201–#204 are closed. The independent scoped review, owner-risk decision, candidate-bound client/soak evidence, recovery evidence, and canary acceptance remain incomplete. Multi-tenancy remains excluded. No RouterOS state changed and no production deployment is verified.

## Previous project snapshot — 2026-11-14 08:18 UTC

**Fresh mainline and RouterOS runtime checkpoint — 2026-11-14 08:18 UTC.** Main is `738c87d1ca7b08fa775db92d4643983d3478e4a0` after PR #990 merged at 08:04:51 UTC. All required PR checks passed; post-merge main CI #43574081230 and CodeQL #43574080451 also passed. PR #990 was documentation-only and did not publish an image. PR #981 remains the latest published immutable candidate documented here, source revision `47dc999e84a33540451ad85e1e217c7c2a89cd03`, ARM64 digest `sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b`.

At 08:18:11–08:18:32 UTC, TLS-verified RouterOS REST and OCI reconciliation found the canary configured with PR #894's immutable digest, and verified the running manifest digest matches it. RouterOS lifecycle health is false. The image-default healthcheck profile is the shell/timeout/wget check against local `/readyz`; its status remains failed/segmentation-fault, with no override and no utility attribution. Filtered container-topic logs returned zero records. Separate bounded direct canary `/healthz` and `/readyz` probes returned HTTP 200/ready at the old PR #894 revision; these are point checks, not acceptance or soak evidence.

Production remains configured by a mutable PR #788 reference with no configured digest. Its running manifest was verified as `sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c`, and RouterOS reported lifecycle health true. Direct production `/healthz` and `/readyz` probes from this host returned status 0, so app readiness from this host is unverified. Neither container runs PR #981. The count-only active-session read returned zero; no identifiers were retained.

Issues #927, #200, and #205 remain open. The unhealthy canary baseline blocks reviewed candidate staging. Candidate-bound live-client checks and soak, deployed recovery checks, independent scoped ASVS assessment, and the separate owner-risk decision remain outstanding. No candidate was staged, no RouterOS state changed, and no production deployment is verified. Multi-tenancy remains excluded.

**Mainline and acceptance checkpoint — 2026-11-14 07:47 UTC.** Main is `d769d822461477c7741db7f09c282adac32e4d0d` after PR #989 merged at 07:31:44 UTC. The required PR checks passed, and post-merge main CI #43571517329 and CodeQL #43571517042 succeeded. PR #989 was documentation-only and did not publish an image. PR #981 remains the latest published candidate documented here, source revision `47dc999e84a33540451ad85e1e217c7c2a89cd03`, ARM64 digest `sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b`.

The latest verified RouterOS readback remains the separate 07:04 UTC checkpoint below; RouterOS was not reread at 07:47 UTC. That read found the canary on old PR #894 with lifecycle health false and a failed default healthcheck, although direct `/healthz` and `/readyz` probes returned 200/ready at that old revision. Production remained configured by a mutable PR #788 reference; its running manifest was verified as the older digest recorded below and RouterOS reported it healthy, while direct production probes from this host returned status 0. Neither container runs PR #981. The count-only active-session read returned zero at 07:04 UTC. These observations are point-in-time evidence and do not establish canary acceptance or production deployment of the candidate.

Issues #927, #200, and #205 remain open. The unhealthy canary baseline still blocks reviewed staging; candidate-bound live-client checks and soak, deployed recovery checks, independent scoped ASVS assessment, and the separate owner-risk decision remain outstanding. No candidate was staged, no RouterOS state changed, and no production deployment is verified. Multi-tenancy remains excluded.

**Fresh mainline and RouterOS runtime checkpoint — 2026-11-14 07:04 UTC.** Main is d390dc54f870c0aac7678f010e147485ce27c9d4 after PR #988 merged at 06:50:50 UTC. All required PR checks, post-merge main CI #43568306103, and CodeQL #43568305902 passed on this commit. PR #988 was documentation-only and did not publish an image. PR #981 remains the latest published tested candidate, source revision 47dc999e84a33540451ad85e1e217c7c2a89cd03, ARM64 digest sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b. Publication is not RouterOS acceptance.

At 07:04 UTC, TLS-verified RouterOS REST and OCI reconciliation verified the canary still runs PR #894, digest sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581, with lifecycle health false. Its default shell/timeout/wget healthcheck remains failed/segmentation-fault; no per-container override or utility attribution was found. Container logging was enabled, but the filtered container-topic log query returned zero records. Separate bounded direct GETs returned 200 for canary /healthz and /readyz, ready at the old PR #894 revision. These point samples do not identify the fault or pass a soak.

Production remains configured by the mutable PR #788 reference, with no configured digest. The running manifest was verified as sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c and RouterOS reported lifecycle health true. Direct production /healthz and /readyz probes from this session returned status 0, so app readiness is unverified from this host. Neither container runs PR #981. The count-only active-session read returned zero; no session identifiers were retained.

An exact scan of the latest 100 #200 comments at 07:04 UTC found no candidate-bound external ASVS review marker or separate owner-risk decision marker for PR #981. Issues #927, #200, and #205 remain open. The unhealthy canary baseline blocks staging; client-dependent checks and soak, the independent scoped review, and owner decision remain outstanding. No candidate was staged, no RouterOS state changed, and no production deployment is verified. Multi-tenancy remains excluded.

**Fresh mainline, RouterOS, and updater-source checkpoint — 2026-11-14 06:38 UTC.** Main is `94fd2a7491decfaafafbdb4734e008922d146afc` after PR #987 merged at 06:36:28 UTC. Every required PR check passed. Post-merge CodeQL #43567170540 passed at 06:38 UTC; main CI #43567170154 was still in progress at 06:40 UTC. PR #987 corrected duplicate-review wording and added a regression guard; it did not publish or deploy an image. PR #981 remains the latest published immutable candidate, ARM64 digest `sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b`.

At 06:28 UTC, a TLS-verified read and OCI reconciliation verified the canary is still running PR #894 with lifecycle health false; the default legacy shell/timeout/wget readiness healthcheck remains failed/segmentation-fault, with no utility attribution. Direct canary `/healthz` and `/readyz` both returned 200/ready at the old PR #894 revision. Production is configured from a mutable PR #788 reference; its running manifest identity was verified and RouterOS reported it healthy. Direct production probes from this session returned status 0, so app readiness from this host is unverified. Neither container is running PR #981. These are point reads, not soak or acceptance evidence.

A fresh count-only read found zero active VPN sessions. At 06:34 UTC, a TLS-verified private updater inventory/export refreshed five script sources and three scheduler entries; all five source fingerprints and all scheduler classifications match the latest prior 2026-11-13 inventory. Two enabled direct bindings resolve to one script; one disabled script-ID selector is only a candidate. No source exactly matches the reviewed template, and all five lack the canary restore verifier. No updater was executed. The lexical screen is not safety approval.

An exact marker scan of the latest 100 issue #200 comments found no candidate-bound external ASVS review record and no owner-risk decision record for PR #981. The independent scoped review, separate owner decision, client-dependent checks, and candidate soak remain outstanding. Issues #927, #200, and epic #205 remain open; #785 is closed as an implementation tracker, with its staging/rollback follow-up still under #205. No candidate was staged, no RouterOS state changed, and no production deployment is verified. Multi-tenancy remains excluded.
**Fresh mainline, RouterOS runtime-health, and direct-readiness checkpoint — 2026-11-14 05:51 UTC.**
Main is `159b4aba009009913b2b9b6160ad4b56e06ecb3e` after documentation-only PR #985 merged at 05:37:09 UTC. All PR checks passed. Post-merge main CI #43562413179 passed at 05:46:25 UTC and CodeQL #43562412936 passed. PR #985 published no dashboard image. PR #981 remains the latest published immutable candidate, ARM64 digest `sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b`, source revision `47dc999e84a33540451ad85e1e217c7c2a89cd03`.

A TLS-verified RouterOS read and OCI manifest reconciliation at 05:31 UTC verified both running image identities. The canary is running the PR #894 image, `sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581`, with lifecycle health false and the legacy shell/timeout/wget healthcheck profile. Production is configured by the older PR #788 tag, but its verified running manifest is `sha256:bd787421bfcc6e356ca9b2b05d98ce07f69493c5eefcaef3cdfc20c2c8fcaa5c`; RouterOS reported its lifecycle healthy. Neither runtime is the PR #981 candidate, and production's tag-only configured reference remains mutable.

A fresh redacted TLS-verified healthcheck classification at 05:51:14 UTC still returned failed/segmentation-fault. RouterOS lifecycle/running/healthy fields were absent, restart count was zero, the default healthcheck was present and matched the reviewed shape, no per-container override was present, and utility attribution was `unattributed`. A bounded 05:27 UTC query found no matching container-topic log entries. The direct app probe at 05:36:43 returned HTTP 200 for canary `/healthz` and `/readyz`, ready at the old PR #894 revision. At 05:38:34, direct `/healthz` and `/readyz` probes for production from this session returned status 0; app readiness was not verified from this host. These point probes do not resolve the RouterOS healthcheck fault or count as a soak.

A TLS-verified count-only RouterOS read at 05:23:20 UTC found zero active VPN sessions and retained no identifiers; client-dependent acceptance remained unavailable at that checkpoint. GitHub shows issues #188–#199 and #201–#204 closed, #200 open, and epic #205 open; the separate canary-fault issue #927 remains open. No candidate was staged, no RouterOS change was made, and no PR #981 production deployment is verified.

**Fresh RouterOS and acceptance-reader checkpoint — 2026-11-14 04:12 UTC.** At the start of this refresh, GitHub `main` was `40fa6b1138e7aefe9a3f38caf447fccd3fc2a87b` after documentation-only PR #983. Its required checks passed; post-merge main CI #43552790940 and CodeQL #43552790800 passed. No PR was open. The latest published, tested ARM64 candidate remains PR #981 at `sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b`, source revision `47dc999e84a33540451ad85e1e217c7c2a89cd03`. Publisher run #43547973327 succeeded. This is publication evidence only, not RouterOS deployment evidence.

At 04:03:17 UTC, direct private GETs returned HTTP 200 for `/healthz` and `/readyz`; readiness was `ready` at the older PR #894 revision. At 04:03:31 UTC, a TLS-verified read-only healthcheck classification returned the categories failed, resource unavailable, segmentation fault, and timeout. There was no per-container command override; the default check matched the previously reviewed shape. These are point observations, not a soak.

At 04:08 UTC, a type-only diagnostic confirmed the live `/rest/system/resource` endpoint returned one JSON object, which the repository acceptance reader previously rejected because it required an array. A focused change now normalizes only that fixed resource path; table endpoints remain array-only. Its focused regression suite passed, and a subsequent TLS-verified read-only acceptance snapshot succeeded at 04:12:26 UTC. That snapshot classified the canary unhealthy on its configured PR #894 digest-pinned image and production healthy with a good healthcheck category on a tag-only reference. Neither running OCI digest was verified. The snapshot also counted zero active VPN sessions without retaining identities. Direct readiness matches the configured canary revision, but it does not pass the RouterOS healthcheck gate.

The candidate-bound external ASVS and owner-risk verifier sampled the latest 100 issue comments and found no marker-bearing records for the current PR #981 candidate. Issue #200 remains open. The canary health fault and absent healthy rollback baseline block staging; zero active sessions defer client-dependent checks. No RouterOS setting, account, container, scheduler, updater, or production state changed. No candidate was staged, restarted, rolled back, promoted, or deployed. Issues #927, #200, and epic #205 remain open. Multi-tenancy remains excluded.

**Fresh repository checkpoint — 2026-11-14 02:58 UTC.** GitHub `main` is at
`47dc999e84a33540451ad85e1e217c7c2a89cd03` after PR #981. All required PR
checks passed, including Python 3.13/3.14, pre-commit, CodeQL, ARM64 build, and
browser/accessibility regression. Main CI #43547973343 and CodeQL #43547973560
passed on this commit. Container publisher #43547973327 completed successfully,
including scans, architecture-specific image publication, attestations, and
runtime smoke tests. The `routeros-stable` manifest read-back matches this exact
commit and identifies the ARM64 image as
`ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-47dc999e84a33540451ad85e1e217c7c2a89cd03-arm64@sha256:89827c2b8a0c9177ca4588890376f136c5789cda787519a13e4a991fed510b6b`.
This is published, tested candidate evidence; it is not RouterOS staging or
production deployment. PR #981 changed RouterOS release-state read
minimization only and did not change router state.

The latest container-state point read recorded in this roadmap was at
2026-11-14 00:28:16 UTC. It found a canary that was unhealthy and not running
the published candidate, while production was running with a tag-only configured
reference and was not verified as running that candidate. Direct health probes
at 00:30:42 UTC returned HTTP 200 for `/healthz` and `/readyz`; readiness matched
the older PR #894 revision. These samples are point observations, not a soak or
candidate acceptance. A count-only active-session read at 02:11 UTC found one
active OpenVPN session; no identity was queried. A read-only property-acceptance
probe at 02:15 UTC confirmed that the current RouterOS accepted the narrowly
requested download/extract failure field. It did not change the router.

No fresh canary/production container health and running-digest reconciliation
was made after the 00:28 point read. No candidate was staged, restarted, rolled
back, promoted, or deployed. Production running digest and health are not
verified for the current main commit.

Issue #927 remains open; #200 and epic #205 remain open. #785 is closed, with
updater reconciliation and healthy-canary rollback tracked as release gates
under #205. Issues #188–#199 and #201–#204 are closed. Outstanding gates include
the canary health fault, candidate-bound independent ASVS review, live-client
checks and soak, and the separate owner residual-risk decision. Multi-tenancy
remains excluded.

**Previous checkpoint — RouterOS Binary API point read at 2026-11-13
23:50:31 UTC; direct private health probes at 23:52:04 UTC.** GitHub `main` is
`57494848e073d3dd7d0e8fced19bb122056b367d` after PR #978. Main CI
#43524964321 and CodeQL #43524964761 passed on this exact SHA. PR #978 did not
publish an image. PR #971 remains the latest published immutable candidate;
publication is not RouterOS acceptance.

The TLS-verified, read-only point read reconciled both running OCI manifest
identities in memory. Neither matched PR #971. The canary remains unhealthy;
its categories are failed, resource unavailable, segmentation fault, and
timeout. Its configured image remains digest-pinned but is not the candidate.
Production remains running with a good healthcheck category and a tag-only
configured image reference. The count-only active VPN session result was zero;
no session identities were queried. This is a point observation, not a soak.

At 23:52:04 UTC, direct private GETs returned HTTP 200 for `/healthz` and
`/readyz`; readiness was `ready` at the old PR #894 revision. These close
samples confirm that the application endpoint responds while RouterOS reports
a failed healthcheck, but do not identify the failing executable or root cause.
No RouterOS setting, account, container, scheduler, updater, or production state
changed. No candidate was staged, restarted, rolled back, promoted, or deployed.

Issue #927 remains open; #200 and epic #205 remain open. #785 is closed, with
updater reconciliation and healthy-canary rollback tracked as release gates
under #205. Issues #188–#199 and #201–#204 are closed. The canary fault,
independent #200 assessment, candidate-bound live-client checks and soak, and
separate owner risk decision remain outstanding. Multi-tenancy remains
excluded.

**Previous checkpoint — RouterOS point read at 2026-11-13 22:44:17 UTC;
paired private probes at 22:46 UTC.** GitHub `main` was
f5be30a62fb36e0401b26c275c59d4105b1d0bfe after PR #977. Its required checks,
post-merge main CI #43519747932, and CodeQL #43519748282 passed. PR #977 is
documentation-only and did not publish an image. PR #971 remains the latest
published immutable candidate; publication is not RouterOS acceptance.

A fresh TLS-verified, read-only Binary API point read verified the running OCI
manifest identities for both canary and production, but neither matched PR
#971. The canary remains unhealthy, with failed, resource unavailable,
segmentation fault, and timeout healthcheck categories. Its configured
reference remains digest-pinned but is not the candidate. Production is running
with a good healthcheck category and a tag-only configured reference; its
running manifest identity was verified but is not the candidate. A count-only
active-session read returned zero; no session identities were queried. This
point observation is not a soak and does not satisfy client-dependent checks.

A direct private HTTP probe at 22:46:15 UTC returned HTTP 200 for both
`/healthz` and `/readyz`; readiness was `ready` at the old PR #894 revision. A
TLS-verified REST healthcheck classification at 22:46:31 UTC again reported
segmentation_fault with a failed prefix, no per-container override, and the
legacy default profile. These close point samples show the app responding
while RouterOS reports a failed healthcheck, but do not identify the failing
executable or root cause. No RouterOS setting, account, container, scheduler,
updater, or production state changed; there was no staging, restart, rollback,
or deployment.

Issue #927 remains open; #200 and epic #205 remain open. #785 is closed, with
updater reconciliation and healthy-canary rollback tracked as release gates
under #205. Issues #188–#199 and #201–#204 are closed. The canary healthcheck
fault, independent #200 assessment, candidate-bound live-client checks and soak,
and separate owner risk decision remain outstanding. Multi-tenancy remains
excluded.

**Superseded checkpoint — 2026-11-13 13:36 UTC; GitHub verified through
13:47 UTC.** `main` was at
`d8a297952933e5d70944871238458b14c21544d5` after documentation PR #969. Its
required checks passed. Post-merge CI #43435515202 and CodeQL #43435515201
passed. PR #965 was the latest published image; PR #969 did not publish or
deploy.

**Prior read-only checkpoint — 2026-11-13 12:21 UTC.** GitHub `main` is at
`c880bceb97a68cf8582e069ff54e96e86359c5b6` after PR #967; PR #965 remains the
latest published image source. A WinBox count-only OVPN query returned zero
active sessions. The canary still reports unhealthy on the old PR #894 image;
production reports healthy with a tag-only configured reference. This does not
establish a healthy rollback baseline, and no candidate staging or production
deployment is claimed. Issues #927, #200, and epic #205 remain open; #785 is
closed, with reviewed updater staging still a follow-up gate under #205.

PR #968 adds candidate-bound runtime-content reconciliation to the read-only
acceptance collectors. The proof resolves and hashes the GHCR manifest and
config, compares RouterOS `image-id` and typed ordered layers in memory, checks
tag stability across the soak, and emits only a boolean plus manifest digest.
The report and runbook changes are not evidence that the live canary passed.

**Verified merge update — 2026-11-13 13:24 UTC.** PR #968 merged into `main` as
`e843e6bca9fae1b62677417d0b331c5a1d94d940` after its required checks passed,
including pre-commit, Python 3.13 and 3.14, CodeQL, Redis recovery, browser and
accessibility regression, and the non-publishing ARM64 build. Post-merge CI and
CodeQL for this commit were still in progress at this checkpoint. The change
updates acceptance tooling and documentation; it did not publish a new image,
change RouterOS state, or collect new live RouterOS evidence. The implementation
still requires a healthy rollback baseline, candidate staging and soak, the
independent #200 security assessment, and a separate owner risk decision before
any production deployment.

**Verified repository and RouterOS checkpoint — 2026-11-13 11:29 UTC.** PR #966 is the current mainline tip at `1d765cf7bf64aaffaf30b3937dc43790c3c09b6b`; its documentation-only changes, required checks, post-merge main CI, and CodeQL passed. PR #965 (`13cae96d27ad42920ca4685116cd475eaa457408`) remains the latest published mainline image source. Its publisher built and scanned both architectures, attested image digests and SBOMs, smoke-tested both runtimes, and published/read back the stable manifest. The ARM64 digest is `sha256:a83094cf709db13248e372b62dd2cdecf14d41ce2b20a88fda7e533a0ccf6f0c`; the AMD64 digest and manifest checksum are in [RELEASES.md](RELEASES.md). Publication is not RouterOS acceptance or proof of a running digest.

The latest RouterOS Binary API read at 11:03:50 UTC found the canary unhealthy on its older digest-pinned PR #894 image and production running with a tag-only configured reference. Neither running OCI digest was verified; neither configured image matches PR #965's candidate. At 11:10:21 UTC, direct canary `/healthz` and `/readyz` probes returned HTTP 200 and readiness `ready` for the old PR #894 revision. A TLS-verified REST comparison at 11:11:50 UTC classified the canary healthcheck as `segmentation_fault` with no per-container override, the reviewed legacy default command shape, and restart count 0; production's healthcheck was `good` with a healthy field, no override, and a different default-check shape. A bounded filtered RouterOS log read found no matching fault records. The PR #965 `--check-only` preflight blocked at `baseline / canary_unhealthy` with `router_writes_may_have_started=false`. A later read-only WinBox container-list view at 11:28:59 UTC showed the canary unhealthy and production healthy; that UI did not expose image references or digests. These point samples do not establish a healthy rollback baseline or identify the failing executable/root cause. Issue #927 remains open. No candidate was staged and no production deployment is claimed.

The 05:46 UTC bounded updater inventory remains `inventory_collected_review_required`: five scripts, three schedulers, two enabled direct name bindings, one disabled script-ID candidate, zero opaque targets, no exact template match, and no reviewed canary restore-verification call in any source. Source fingerprints matched the private export; this bounded comparison is not semantic safety approval. No updater was run. A PR #935 `--check-only` preflight at 04:14 UTC returned `preflight_blocked / baseline / canary_unhealthy` with `router_writes_may_have_started=false`; it did not stage the candidate. The canary remains unverified as a healthy rollback baseline, so candidate staging remains blocked. Issues #188–#199 and #201–#204 are closed; #200, #927, and epic #205 remain open. GitHub issue #785 was closed when PR #962 merged; installed updater source reconciliation and healthy canary rollback acceptance remain open release gates under #205. No RouterOS setting, account, password, container, scheduler, updater, or production state changed; no staging, restart, rollback, updater execution, or deployment occurred. Multi-tenancy remains excluded.

### Earlier observations in this sequence — 2026-11-12 17:19–18:02 UTC

TLS-verified, read-only RouterOS API observations between 17:19 and 17:24 UTC found the canary unhealthy and configured to the pinned PR #894 image, not PR #935. The direct private canary `/healthz` and `/readyz` requests returned HTTP 200, with readiness `ready` at the PR #894 revision. A separate healthcheck read classified the RouterOS status as failed/segmentation-fault; no per-container command override was present, and the default command matched the reviewed legacy timeout/wget readiness-check shape. The failing executable and cause remain unknown.

The same bounded container snapshot at 17:19 UTC found production running with a tag-only configured reference. TLS-verified healthcheck reads at 17:23 and 18:02 UTC returned `good`, with no per-container command override; the 18:02 default command did not match the reviewed healthcheck shape. Direct private production `/healthz` and `/readyz` probes from the collection host at 17:24 and 18:02 UTC returned no HTTP status. That transport result does not establish that the production container is unhealthy. Neither running OCI manifest digest is verified.

The count-only active OpenVPN query at 17:47:24 UTC returned zero. It requested only the service field and saved no session details. No session identifiers or addresses were requested or retained, so current client-dependent #200 checks remain unverified and are deferred until the disposable client is connected.

A bounded TLS-verified RouterOS log query at about 17:54 UTC returned no records matching the healthcheck/fork/segmentation-fault filter. Raw log lines were neither printed nor retained. This limited negative observation does not establish that no fault occurred or explain the canary failure.

An offline #785 source recheck compared the retained private source export with the later 13:50 UTC inventory. All five source fingerprints and all three scheduler classifications matched. None of the five scripts exactly matched the reviewed template, and all five were missing the canary restore-verification check. The comparator found zero added credential, private-key, destructive-operation, or fetch/download token markers relative to that template; this token comparison is not semantic approval or an updater safety review. The installed updater remains disabled.

The unhealthy canary is not a verified healthy rollback baseline, so PR #935 remains unstaged; its source includes PR #926's exec-form healthcheck fix, which has not been validated on RouterOS. Formal release v2.7.0 remains the latest numbered release. Issues #927, #785, #200, and epic #205 remain open. Within the original #188–#204 roadmap, #188–#199 and #201–#204 are closed; #200 remains open. No RouterOS setting, account, password, container, scheduler, updater, or production state changed; no staging, restart, rollback, or deployment occurred. Multi-tenancy remains excluded.

### Previous checkpoint — PR #938 (2026-11-12 about 11:18 UTC)

PR #938 merged to
`main` as `6290c4d026d9a139bd5af7b660092e5bb08a073b`. It adds a fail-closed
promotion gate requiring a current, candidate-bound independent security
assessment and a separate owner accepted-risk decision. PR checks, including
Python 3.13/3.14, browser/accessibility regression, pre-commit, CodeQL, and the
ARM64 build, passed. Post-merge CI run #43207941928 and main CodeQL run
#43207942515 also passed. No publisher run was triggered for this tooling
change; PR #935 remains the latest published image source. The code gate is
not the assessment or owner decision; issue #200 remains open.

Fresh TLS-verified read-only RouterOS point checks on 2026-11-12 at about
11:16–11:17 UTC found the canary unhealthy with its PR #894 image configured
by digest; the production container was running with a tag-only configured
reference. Neither running image digest was verified. The RouterOS healthcheck
still classified as a segmentation fault, with the default check present and
matching the reviewed shape and no custom command override. Separate direct
canary `/healthz` and `/readyz` probes returned HTTP 200 and `ready` for the
PR #894 revision. These isolated checks do not satisfy candidate acceptance or
authorize staging. No router write, restart, rollback, updater execution, or
production change occurred. The latest published image source remains PR #935;
PR #938 did not publish a new image.

Formal release **v2.7.0** remains the latest numbered release. PR #935
(`3f8fc22ec3166b3074fb54f54c79d6dede256ed4`) is the latest published mainline
image source. Post-merge main CI run #43174815746, main push analysis run
#43174814930, and container publisher run #43174815700 passed. The publisher
built and scanned both architecture images and published/read back the stable
manifest. Exact immutable tags, digests, and manifest checksum are in
[RELEASES.md](RELEASES.md). PR #935 has not been staged on RouterOS. Its
timestamp validation hardening improves the supplied-sample comparator; it
does not prove live RouterOS/API/browser or reconnect behavior.

A read-only WinBox container-table view at about 09:04 UTC on 2026-11-12 showed the canary unhealthy and production healthy. A TLS-verified read-only REST classification at 09:07:57 UTC categorized the canary healthcheck as failed/segmentation-fault; the custom command was absent, the default legacy shell/timeout/wget readiness check was present, lifecycle fields in that narrow result were absent, and restart count was 0. The exact failing executable and root cause remain unknown.

A separate REST configuration snapshot at 08:44 UTC identified the canary as configured for PR #894's older pinned ARM64 digest and production as tag-only. A narrow image-identity read around 09:17 UTC confirmed only that the canary reference remained digest-pinned and production remained tag-only. Both image-id properties were opaque 64-hex hashes unequal to the known PR #894 and PR #935 OCI manifest digests. The current MikroTik CLI reference lists image-id as a read-only string but does not define it as an OCI manifest digest. Neither running registry digest is verified. The earlier 08:22 UTC bounded /healthz and /readyz probes returned HTTP 200/ready for PR #894; they were separate point samples. PR #935 is still unstaged. Issues #927, #785, and #200 remain open, and no canary candidate acceptance or production deployment is claimed.

PR #932 merged at `8aba6f69c8e982af3d28d8dd9ab2055313ae284c`; post-merge main
CI run #43158080040 and CodeQL run #43158079958 passed. This documentation-only
merge published no image. At that checkpoint, PR #926 was the latest published image and had
not been staged. A later read-only WebFig point check on 2026-11-12 showed the
canary unhealthy and production healthy; production's latest verified running
digest remains unknown. Issue #927 tracks candidate device validation and
resolving the healthcheck fault. Issue #785 remains open for updater safety and
live canary-only staging/rollback. The staging CLI now emits redacted structured
diagnostics, but device acceptance remains open and the installed updater stays
disabled. Issue #200 candidate acceptance remains open. No router write,
production change, new numbered release, or production deployment is claimed.

PR #933 merged at `31f4976d98526d8629797ceb3bf3ecebb672d45d` after its required
CI and CodeQL checks passed. It adds versioned, allowlisted failure diagnostics
to the #785 canary staging CLI; it does not change RouterOS state or publish an
image. Post-merge CodeQL run #43163704180 and main CI run
#43163704164 both passed for the merge SHA. All main CI jobs passed, including
Python 3.13/3.14, pre-commit,
security scans, Redis integration/evidence attestation, Socket.IO same-origin,
rendered browser/accessibility regression, and ARM64 image build.
No container publisher run appeared for this merge. A TLS-verified read-only
REST point read at 05:54 UTC could not classify either container's lifecycle;
it confirmed only that the canary's configured reference is digest-pinned,
production's is tag-only, and neither running digest is verified. A separate
read-only WebFig point check at 05:56 UTC showed the canary unhealthy and
production healthy. WinBox was reachable, but its accessibility tree exposed
no container status. These point checks do not meet canary or
production acceptance. A TLS-verified read-only healthcheck classification at
06:06 UTC again reported the segmentation-fault category, with no container
override present and the image default matching the reviewed healthcheck shape.
The raw status and command were omitted; the exact failing executable and root
cause remain unknown.

A subsequent read-only healthcheck-status read at 06:14 UTC again showed the
canary unhealthy. RouterOS reported that the timeout healthcheck process could
not fork because a resource was temporarily unavailable, followed by a
segmentation-fault marker. This identifies the immediate fork failure but does
not establish its underlying cause or identify the faulting process.


On 2026-11-04, RouterOS was read back with the exact immutable PR #894 ARM64
candidate configured. Initial authenticated readiness returned revision
`84a3148de713abe49be0c7be8f21caa652b68dd9`, and the bounded readiness probe
and container health were healthy. A later same-day probe found the canary
unhealthy and bounded in-container `/healthz` and `/readyz` requests timed out.
The cause was not established. After an authorized restart of canary only,
RouterOS's healthy marker returned; post-restart revision read-back and
sustained health remain unverified. Production was not changed. An authenticated
foreground Connections page showed a live Socket.IO stream; after the
disposable test session was terminated, the page showed zero connected devices
and an ended history row without a reload, with a fresh SSE fallback. The client
later reconnected automatically and appeared on the same page with a fresh SSE
snapshot, also without a reload. This is qualitative disconnect/reconnect
evidence only; event and reconnect latency were not measured against the
one-second target, and a RouterOS API interruption was not simulated. The test
client reconnected at that observation. Background tabs intentionally pause the live
transport and reconnect when foregrounded; the stale indicator seen in a
background tab was followed by a fresh foreground stream.

Candidate-specific acceptance remains open: the measured 30-minute freshness
and resource window; connect/reconnect latency; RouterOS API interruption and
snapshot recovery; counter reset and event ordering/loss/duplication; Binary
API/REST parity; Redis outage and recovery; SQLite restore and interrupted-write
checks; authorization/privacy checks; and canary rollback rehearsal.
Issue #785 remains open for updater safety, staging-failure diagnostics, and the
reviewed canary-only staging/rollback path. PR #902 merged as efd634d and fixed
Windows 8.3 path aliases in local inventory/comparison tools; PR #906 merged as b0dfe22 and made offline scheduler resolution conservative. PR #904 clarified
historical canary evidence. These offline tooling changes did not change device
state, and neither provides device-side inventory. On 2026-11-11, the checked-in collector completed a TLS-verified,
read-only Binary API collection under the verified existing
`read,api,rest-api` group with one existing group member. The report was
classified `inventory_collected_review_required`.
The earlier 13:02 UTC report predates this policy change. The returned inventory
contains five scripts and three scheduler entries; the
redacted collector reported two direct bindings and one internal script-ID
candidate, with no opaque or ambiguous targets. A separate private read-only
export at 22:45 UTC matched all five source hashes and all three scheduler
classifications to that report. Two enabled script-run events resolve by unique
name to the first returned source. The disabled event uses
`/system/script/run` with the exact internal ID of the fourth source. MikroTik
documents `run` by ID or name ([RouterOS Scripting
reference](https://help.mikrotik.com/docs/spaces/ROS/pages/47579229/Scripting));
the configured target is therefore resolved within the exported set. The
scheduler remains disabled and was not executed. The authorized API print
replies do not prove exhaustive RouterOS visibility, and the member's
source-address restriction remains unverified. No account was created and no
password was changed.

None of the five installed sources exactly matches the reviewed repository
template. The offline comparator flags the canary restore verifier/call site as
missing in each. The fourth source contains container stop/set/update/start
operations and production references; static inspection does not establish
safe execution or rollback. Keep the dedicated updater disabled. No RouterOS
script, scheduler, configuration, container, account, VPN policy, or production
setting changed during collection. Continue #785 through staging-failure
diagnostics and rollback only when its safety gates permit. Production
promotion remains gated on candidate-bound acceptance.

### Earlier RouterOS point check — 2026-11-12 07:38–07:40 UTC

A read-only WinBox observation at 07:38 UTC showed the canary unhealthy and
production healthy. A separate TLS-verified REST configuration read-back at
07:39 UTC found the canary still pinned to the older PR #894 image, not PR #935,
and production configured by a tag without a digest. Neither running registry
digest was verified. The canary healthcheck continued to report process/fork
resource exhaustion followed by a segmentation-fault marker; the failing
process and root cause remain unknown. No RouterOS write, staging, rollback, or
production change was made. The canary is not a healthy rollback baseline, so
the staging preflight blocks before writes. PR #935 remains unstaged; candidate
acceptance and production promotion remain gated.

### Historical deployment checkpoints

Earlier checks for PR #862 and prior candidates are historical and do not
describe the current canary image. The 2026-10-30 checkpoint is retained below
for its audit trail.

Code Scanning returned zero open alerts on 2026-10-30; that does not replace
the independent security review. PR #849 distinguishes RouterOS HTTP 401
credential rejection from HTTP 403 permission denial without counting
permission or availability failures toward the bad-password lockout budget.
PR #830 is documentation-only and adds an offline comparison risk flag; it
changes no running application or RouterOS state.

Earlier authenticated dashboard and Connections observations used the prior
PR #806 image. They showed the live indicator and a disconnect reflected
without a page reload, but did not measure candidate-bound event latency or
freshness. The 2026-10-28 WinBox read-back for PR #862 confirms a matching
published ARM64 digest prefix, `HEALTHY` container status, and one resource
sample; it does not establish the exact readiness revision or sustained
resource impact. No candidate-specific dashboard session-event result is
asserted. The installed
updater and scheduler bindings remain unreconciled, and the updater was not run.
Keep automated updater use and production promotion gated on source/binding
reconciliation, deployed security review, and candidate-bound live acceptance.

The prior exact digest-bound canary read-back, on 2026-10-24, was PR #806. That
read-back confirmed the exact PR #806
ARM64 tag and healthy readiness. Sparse read-only samples over approximately
nine minutes showed 0.6–0.8% CPU and 38.6 MiB memory. A later WinBox
observation on 2026-10-25 showed the canary healthy with embedded revision
`79816625e493f9581e7389b95760403ac6c9a327`, but did not read the full
configured tag or digest. Its Stats view showed 0.7% CPU, 60.9 MiB memory, and
0 B swap. This supersedes the earlier stopped-state inventory but is not the
required 30-minute soak or sustained-resource result. The canary dashboard was
at its application sign-in form in the 2026-10-25 browser view. Authenticated
event latency, traffic freshness, reconnect, snapshot recovery, session
authorization, and a candidate-specific rollback rehearsal remain unverified.
On 2026-10-27, an authenticated Connections-page
spot check on that existing canary showed changing traffic samples and a
disposable test-session disconnect appearing as zero active devices and an
ended history row without a page reload. This is qualitative stream evidence,
not measured latency/freshness, reconnect/snapshot recovery, a 30-minute soak,
or acceptance of PR #862. No production image change is claimed; these are not
full acceptance or production promotion.

Earlier qualitative observations of live changes without refresh are not
measured latency or freshness acceptance. Two bounded, read-only source reviews
against PR #791's commit found no confirmed authorization bypass in their
reviewed paths. PR #798 and the later PR #803 candidate include the same-origin
polling protections; PR #803's publisher and artifact verification passed.
Manual canary staging is recorded above, but it does not establish live-event
latency or freshness.
The assurance matrix remains PARTIAL pending deployed proxy verification and
complete control review. Candidate-specific live acceptance, physical-host
credential-memory/log review, and the named owner risk decision remain open.
No production promotion is claimed here.

GitHub closed [issue #785](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/785)
when PR #962 merged. Its unfinished updater reconciliation and safe
canary-only staging follow-up remains under epic #205. PR #791 adds
step-level diagnostics and PR #797 verifies rollback in the checked-in
example. PR #851 adds a TLS-verified, print-only local inventory collector for
RouterOS scripts and scheduler bindings. Its successful 2026-11-11 run returned
five scripts and three scheduler entries, classified two direct bindings and
one internal-ID candidate, and reported no opaque or ambiguous targets in the
returned data. The redacted collector comparison reported no exact match to
the checked-in reviewed templates; it does not review the installed source
code. Each of the five assessments flags missing canary rollback/restore
verification. An earlier, separately supplied WinBox view recorded the
inventory identity's `read,api` group and source-address restriction. A later
screenshot showed existing terminal scrollback with additional group
privileges, but the GUI denied terminal interaction and no fresh RouterOS
read-back was obtained. Current role and source restrictions remain
unverified, and least-privilege is not validated.
The report remains review-required and does not prove exhaustive record
visibility. The private report/fingerprints remain operator-controlled. No
RouterOS script, scheduler, or configuration changed during collection.
Private source review and binding reconciliation remain outstanding; the
collector has not resolved the mismatch. The installed updater was not run.
Historical record: PR #806 was manually staged on canary and its exact embedded
revision and healthy readiness were read back at that time. That record does
not describe the current canary; see the Current project snapshot above for the
later PR #894 read-back and restart, after which revision and sustained health
remain unverified. No PR #806 rollback rehearsal or 30-minute soak is recorded.
The original updater error source remains unknown; authenticated live
acceptance remains open.

The next formal release remains gated on candidate-specific canary acceptance
and the security review below. Do not create or publish v2.8.0 until the gates
pass.

## Issue status

| Status | Issues | Scope |
| --- | --- | --- |
| Closed in GitHub — core implementation; follow-up UX validation remains | [#188](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/188), [#189](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/189), [#191](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/191), [#192](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/192) | Role-aware Dashboard quick-action visibility has a template regression test; original deep-link fragments have browser regression coverage. Sample-age and reconnect state are implemented and covered by PR #832. Remaining: complete the documented human task study and assistive-technology review. Freeze/Resume and graph range controls were conditional or not explicit in the issue criteria. |
| Closed in GitHub — implementation; follow-up UX validation remains | [#190](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/190) | PR #907 merged on 2026-11-11. Managers can select active connections; each queued disconnect reuses the live single-session impact review, reason, typed confirmation, and one-use token. Live updates preserve selection/focus/scroll and remove ended sessions. No batch-disconnect endpoint was added. Human task-study and assistive-technology follow-up remain separate UX validation work. |
| Closed in GitHub — core implementation; follow-up polish identified | [#193](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/193), [#195](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/195), [#204](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/204) | Connection Doctor and safe support bundles are implemented. Integration event type and delivery outcomes (delivered, pending, dead-lettered) are filterable and covered by a rendered regression. Doctor results now link only to allowlisted dashboard destinations; certificate/profile context remains a follow-up. Timeline remains explicitly bounded and incomplete. |
| Closed in GitHub — runtime cadence fix merged; live SLO evidence remains | [#198](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/198) | PR #838 makes the runtime honor a one-second start-to-start interface-sample cadence and retains a five-second delay for API-error retries, with regression coverage. This fixes the implementation gap; the measured canary freshness/latency window remains open under #200. Redis recovery and SQLite/WAL fault coverage remain implemented. |
| Complete | [#201](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/201), [#202](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/202), [#203](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/203) | RouterOS least-privilege diagnostics, mutation safety, SBOM/provenance and compatibility policy |
| Closed in GitHub — implementation; device/certificate acceptance remains | [#194](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/194) | PR #676 adds explicit active-session termination before deleting a VPN user, with mocked ordering/failure tests. PR #702 adds a collapsed, read-only CRL configuration observation to Device Profiles without restoring the removed overview alert. PR #705 hardens cleanup of temporary RouterOS profile-export artifacts. PR #707 gates retirement on testing the replacement identity; PR #718 adds fail-closed checkpoint-failure coverage; PR #722 rejects stale, malformed, missing-expiry, and wrong-CA CRL snapshots. PR #730 requires both the stored RouterOS certificate ID and normalized fingerprint to match for a read-only inventory match. PR #737 adds a candidate-bound, operator-attested certificate-lifecycle evidence gate; its merge does not itself prove a successful live lifecycle test. The GitHub issue is closed, but candidate/device-backed CRL freshness, staged renewal and retirement, fresh-connect rejection, active-session behavior, read-back, and canary rollback evidence remain release gates tracked by #205. Profile recovery issues a new identity rather than re-downloading a retained private key. |
| Complete — acceptance tooling; live gates remain | [#199](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/199) | Closed by PR #709. The bounded read-only collector and SQLite restore verifier are implemented. Candidate-matched live soak, deployment, and rollback evidence remain release gates tracked by #205 (device/certificate acceptance) and #200 (security assurance); closing this implementation issue does not claim device acceptance. |
| Open — canary healthcheck | [#927](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/927) | The following dated observations are historical. PR #926's exec-form healthcheck was present in the then-latest published candidate PR #981, but it remains unvalidated on RouterOS. PR #984 fixed the collector's singleton resource response so it can collect acceptance state; this does not change the image or remediate the device healthcheck. A TLS-verified read-only classification at 05:03:08 UTC still reported failed, resource unavailable, segmentation fault, and timeout categories; no per-container healthcheck command was present, and the default command matched the reviewed shape. Lifecycle and running fields were absent. A redacted TLS-verified classification at 05:18:22 UTC again returned failed/segmentation-fault; lifecycle/running/healthy fields were absent, restart count was zero, and utility attribution remained `unattributed`. Direct private `/healthz` and `/readyz` probes at 05:04:06 returned HTTP 200/ready at the PR #894 revision. A 05:05:59 UTC REST read found the canary reference digest-pinned but not PR #981; production remained tag-only with a good healthcheck category and healthy field true. Neither running OCI digest was verified. A fresh TLS-verified count-only session read at 05:23:20 UTC returned zero active VPN sessions; no identifiers were retained. A prior 00:31 UTC check-only preflight blocked at baseline / canary_unhealthy with `router_writes_may_have_started=false`. These observations do not identify root cause, establish a healthy rollback baseline, or satisfy soak/acceptance. PR #981 remains unstaged; preserve the guard. A fresh redacted TLS-verified classification at 05:51:14 UTC still returned failed/segmentation-fault; RouterOS lifecycle/running/healthy fields were absent, restart count was zero, the default check matched the reviewed shape, no override was present, and utility attribution was `unattributed`. The verified running canary manifest remains the old PR #894 image, not candidate PR #981. The 05:36:43 direct probes returned 200/ready at PR #894 and do not clear the RouterOS fault or satisfy soak/acceptance. At 06:28 UTC, a fresh read again found the PR #894 canary unhealthy with failed/segmentation-fault healthcheck status, while direct readiness was 200/ready at that old revision; the log query returned no container-topic records. Candidate #981 remains unstaged, and no root cause or acceptance is claimed.  At 07:04 UTC, TLS-verified RouterOS/OCI reconciliation confirmed the canary still ran the old PR #894 image at digest sha256:3b5f3304ded4bd0cf09855575f27a8fffa225efe4ef940a0d7e2f25734d6c581 with lifecycle health false. The default shell/timeout/wget check remained failed/segmentation-fault, with no override and utility attribution unavailable. Container logging was enabled, but the filtered container-topic log query returned zero records. Direct /healthz and /readyz returned 200/ready at PR #894. Production remained configured by a mutable reference; its running manifest digest and RouterOS lifecycle health were verified, while direct production probes returned status 0. Neither container ran PR #981. No candidate was staged and no RouterOS state changed.  Current Dec 3 17:09 UTC: canary `/healthz` is `ok`, `/readyz` is `ready` at #1068, and the fresh dashboard health refresh passed 6/6. The completed 30-minute router observation failed with 30/31 Binary API-stage failures; keep open pending reliable paired sampling, strict runtime identity, and candidate-bound acceptance. |
| Open — security assurance | [#200](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/200) | PR #938 adds a fail-closed gate for a current independent, candidate-bound scoped ASVS review and separate owner accepted-risk evidence. PR #984 fixes collection of the RouterOS resource singleton but provides no candidate-bound security or device acceptance. The latest candidate is PR #981, whose publication is not RouterOS acceptance. A 05:05:59 UTC TLS-verified read found the canary configured with a digest-pinned reference that is not PR #981 and production configured by tag; neither running digest was verified. The canary lifecycle/running fields were absent and healthcheck categories still included failed and segmentation fault; production's healthcheck was good with healthy true. Direct readiness at 05:04:06 matched old PR #894 while RouterOS still reported the healthcheck fault. A fresh TLS-verified count-only session read at 05:23:20 UTC returned zero active VPN sessions; no identifiers were retained. The verifier found no marker-bearing external-review or owner-risk record for PR #981 among the latest 100 issue comments. Candidate-bound live-client acceptance, deployed Redis/SQLite recovery and resource soak, an independent scoped assessment, and the owner decision remain outstanding. The 05:51:14 UTC redacted healthcheck classifier still reports failed/segmentation-fault. Runtime reconciliation at 05:31 verified the canary on PR #894 and production on older PR #788; neither is PR #981. Direct canary readiness was 200/ready at 05:36:43, while production direct endpoints returned status 0 at 05:38:34 from this session. The last count-only active-session result was zero at 05:23:20; no identifiers were retained. Candidate-bound client checks, deployed recovery/soak, independent scoped assessment, and owner decision remain outstanding. At 06:31 UTC, an exact scan of the latest 100 issue comments found zero external-review and owner-risk marker records for PR #981. The formal independent assessment and separate owner decision remain absent.  At 07:04 UTC, the latest-100-comment scan found no external-review or owner-risk marker for PR #981. The count-only session read returned zero active sessions, and neither running container was PR #981. Candidate-bound client acceptance, deployed Redis/SQLite recovery and resource soak, independent scoped assessment, and owner decision remain outstanding.  Current Dec 3 17:09 UTC: the canary point check is ready, but the latest 30-minute observation failed and recorded no active VPN session. No candidate-bound traffic/live-update/reconnect window, independent scoped ASVS review, or separate owner residual-risk decision is verified. Production remains on revision `ed0925e589bb328842bbcc94962e6601430d3d67` with the legacy Add form. |
| Open — reopened for device follow-up | [#785](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/785) | GitHub closed #785 when PR #962 merged at 07:11 UTC; it was reopened on 2026-12-01 because canary staging and rollback evidence remain incomplete. The PR adds an operator-reviewed production rollback helper with exact previous-good image identity, one-use authorization, single-instance execution, VETH-bound readiness, and journal read-back; it was repository-only and was not executed on RouterOS. The 05:46 UTC bounded inventory returned five scripts and three schedulers: two enabled direct name bindings, one disabled script-ID candidate, and zero opaque targets. All five source fingerprints matched the private 03:43 UTC source export, but all five lack the reviewed canary restore-verification call and none exactly match the template. The bounded marker comparison is not semantic approval; no updater was run. Installed updater source reconciliation and healthy canary rollback/acceptance remain open release gates under #205. At 06:34 UTC, refreshed source fingerprints and scheduler classifications matched the latest 2026-11-13 inventory; two enabled direct bindings map to source 1, the disabled script-ID selector is only a candidate for source 4, and all five sources still lack the reviewed restore verifier. Raw source remains private and no updater was run. |
| Open — tracking epic | [#205](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/205) | Keep open until device/certificate acceptance, installed updater source reconciliation and reviewed canary rollback under reopened #785, #927 healthcheck remediation, and #200 candidate-bound acceptance, formal scoped ASVS review, and owner decision pass. PR #984 merged a read-only acceptance-collector fix; At the 2026-11-14 checkpoint, PR #981 was the latest published immutable ARM64/AMD64 image; publication did not establish RouterOS acceptance. A 05:05:59 UTC read found the canary digest-pinned but not on PR #981 and production tag-only; neither running OCI digest was verified. Direct canary probes at 05:04:06 were ready at the PR #894 revision while the RouterOS healthcheck still faulted. A fresh TLS-verified count-only session read at 05:23:20 UTC returned zero active VPN sessions; no identifiers were retained. The canary healthcheck still reports failure and its lifecycle fields are absent; the earlier stage preflight blocked at the unhealthy baseline. PR #981 is unstaged; production deployment is unverified, and multi-tenancy remains excluded. A fresh redacted 05:51:14 UTC healthcheck classifier still returned failed/segmentation-fault. The 05:31 runtime reconciliation verified the canary on PR #894 and production on older PR #788; neither is candidate PR #981, and production remains configured by tag. Direct canary health/readiness was 200/ready at 05:36:43, while production direct health/readiness returned status 0 at 05:38:34 from this session. No PR #981 candidate staging or production deployment is verified. At 06:28–06:34 UTC, refreshed reads still found the old unhealthy PR #894 canary, mutable PR #788 production configuration, and the unchanged updater-source set. No candidate was staged and no production deployment occurred.  At 07:04 UTC, the canary remained on the old unhealthy PR #894 image and production remained configured by a mutable reference; neither was PR #981. No candidate was staged, no RouterOS state changed, and no production deployment is verified.  Current Dec 3 17:09 UTC: issues #188–#199 and #201–#204 are closed; #200 remains open. Follow-ups #1064/#1065 and #785/#927 are also open. Canary serves the simple Add form and is point-ready; the 30-minute observation failed (30/31 Binary API-stage failures, zero active clients). Production still serves the legacy Add form. Complete candidate-bound client acceptance, reliable API/parity sampling, running-digest identity, backup/restore, isolation/rollback, #200 review and owner decision before production promotion. Multi-tenancy remains excluded. |

PR #776 added a regression-tested logout ordering fix: revoke the session
before writing the audit event. PR #778 added redacted origin-rejection
diagnostics and Engine.IO handshake SID binding. PR #791 and #797 improve the
checked-in example RouterOS updater; neither installs nor executes it. PR #794
added WebSocket Origin and admin-session revocation-reference hardening.
PR #798 adds evidence-gated originless polling and browser coverage. PR #889
merged Engine.IO quota-retention hardening, and PR #891 rejects ambiguous
handshake query parameters and prevents new polling handshakes from bypassing
the quota reservation. PR #891's post-merge CI, CodeQL, and image publication
passed. PR #893 was published with passing CI, CodeQL, image publication, and
attestations; PR #935 subsequently superseded it as the published image at that
earlier checkpoint. Immutable tags and digests are in RELEASES.md. Historical
#894 canary read-backs and their limits are recorded in the checkpoints above;
publication does not satisfy the live acceptance
gates. PR #830
improves offline updater comparison only. PR #851 adds local read-only
inventory tooling for #785. The 2026-10-30 WinBox view did not establish the
`*8` internal-ID target or prove inventory exhaustiveness.
A separate read-only source-fingerprint follow-up recorded on #785 found no
match to three reviewed examples. On 2026-11-11, the existing redacted inventory
was compared locally and in memory with historical `.rsc` and updater-named
files reachable from refs in this checkout at main commit
`778642bc9ff7c8fb728225eaadd75d3f8d76a495`; no exact matches were found.
This bounded search does not include detached Git objects, other local clones,
untracked operator copies, or RouterOS source not returned by the collector.
Because the report omits raw source, installed behavior and scheduler binding
remain unresolved; it also does not prove caller authorization or RouterOS-side
visibility. No RouterOS mutation occurred.
The 2026-10-30 read-back below is historical: it covered PR #862 only and
returned revision `445c1d5ca0f28174629be8e8cd94f04de132f0fc`. It predates the
PR #894 canary checkpoint recorded at the top of this roadmap. The 30-minute
live-acceptance and rollback gates in #200 and #205 remain open.

PR #866 merged on 2026-10-27 as `25e67872beeb328661a71e3d97d655b6fe44844b`.
It serializes reviewed VPN-user mutations across dashboard instances,
revalidates `users.manage` after lock acquisition, and checks both
`users.manage` and `session.manage` from one fresh role snapshot for password
changes. Hosted
CI passed, including Python 3.13/3.14, browser/accessibility, CodeQL, Redis
recovery, and ARM64 build/smoke. This is repository evidence only: PR #866 did
not publish or deploy a new image or change RouterOS. It does not satisfy the
candidate-bound acceptance gates in #200.

The ASVS matrix classifies V8.3.2 as a known product gap. Active live streams
now use a one-second application role-cache interval; ordinary authenticated
requests retain the 15-second interval. The current [MikroTik REST API manual](https://manual.mikrotik.com/docs/developer-guides/rest-api/)
also says group-policy edits take effect when the REST API login is renewed,
up to 10 minutes later. That REST behavior is not verified on deployed
RouterOS 7.24.5, so neither application interval is the full device-backed
revocation bound. The natural-deadline regression proves only the bounded
application cache behavior; it is not an immediate-revocation mitigation. The
one-second value is a freshness threshold, not a polling timer; SSE checks on
its two-second loop, plus RouterOS REST latency. A process-wide semaphore caps
live role refreshes at four concurrent checks and denies stale live requests
when saturated. No immediate RouterOS change notification or alert-and-revert control is present.
Canary acceptance must separately measure a user-group reassignment and, in a
disposable test setup, a group-policy edit without changing the production
administrator's group or policy.

Historical note: PR #806 was the latest digest-bound canary read-back at that
time. A later WinBox view confirmed its embedded revision and healthy marker,
but did not confirm the configured tag or digest. The latest documented canary
checkpoint is PR #894, described in the project snapshot above; its post-restart
revision and sustained health remain unverified. Neither record establishes a
passed 30-minute soak or rollback rehearsal. No live telemetry/security
acceptance or production promotion is claimed. See the
[candidate report](LIVE_TELEMETRY_ACCEPTANCE_REPORT.md).

PR #730's identity guard, PR #740's session-polling hardening, PR #741's
RouterOS error redaction, PR #745's preservation of sessions when initial
interface counters are incomplete, PR #751's session-expiry/WAL-startup
hardening, PR #754's duplicate-Origin rejection, and PR #755's session-bound
live telemetry revocation are included in the latest published candidate.
PR #737 adds a candidate-bound acceptance evidence gate. These merges and their
publication do not prove the pending device-backed live acceptance criteria.

## Issue #200 — fresh RouterOS role checks

The current source candidate replaces REST-backed role reads at login,
reauthentication, and live-session revalidation with a fresh, verified TLS
Binary API connection. The connection authenticates the same RouterOS account,
then reads only that account's enabled state/group and that group's policy
using exact-name filters and path-specific read-only allowlists. The client
requests only the account's enabled state/group and the group's policy, then
projects the response to those approved properties before role evaluation.
RouterOS may return additional properties despite `.proplist`; this does not
claim the wire response contains only the requested properties. The fresh
Binary API role check requires `api` and `read` permissions, API-SSL reachability,
and a trusted API-SSL certificate. Normal dashboard sign-in also verifies
credentials through RouterOS REST, so the account additionally needs the
`rest-api` permission. A process-wide semaphore limits concurrent checks to
four. The connection is closed after the lookup.

This is a source mitigation candidate. It does not establish how a deployed
RouterOS version applies account disablement, group reassignment, or policy
changes to new Binary API logins, nor does it establish acceptable TLS/login
churn under concurrent streams. Keep V8.3.2 and issue #200 open until a
disposable RouterOS test measures those transitions, live-stream revocation,
and API-SSL service behavior. No RouterOS account or configuration change is
part of this source work.

## Acceptance principles

- RouterOS remains the source of truth; live dashboard updates must not require
  a page refresh or silently pause streaming.
- Canary evidence must match one immutable candidate and an explicit
  observation window. Missing or stale measurements fail closed.
- Promotion is gated on measured session-event latency, traffic freshness,
  reconnect and snapshot recovery, event/counter integrity, Redis delivery,
  resource impact, persistence/restore, rollback, and security checks.
- Production is not changed as part of public CI. High-impact router changes
  require an explicit, reviewed maintenance procedure.
- Credentials, private keys, client profiles, router exports, hostnames,
  addresses, user/session data, deployment assignments, and raw time-series
  telemetry stay out of public issues, pull requests, and repository documents.
  Public records may include redacted candidate-bound point samples and
  aggregate outcomes needed to describe acceptance.
- No multi-tenancy work is planned.

For implementation details, see the linked issues and
[`SECURITY_ASSURANCE.md`](SECURITY_ASSURANCE.md). For the current public artifact
record and redacted procedure, see [`RELEASES.md`](RELEASES.md) and
[`ROUTEROS_ACCEPTANCE.md`](ROUTEROS_ACCEPTANCE.md). The acceptance report
contains artifact evidence and redacted current gate status:
[`LIVE_TELEMETRY_ACCEPTANCE_REPORT.md`](LIVE_TELEMETRY_ACCEPTANCE_REPORT.md).
