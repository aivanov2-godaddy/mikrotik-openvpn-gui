# Security checks and evidence boundaries

Issue [#200](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/200) tracks this work. A scanner result and an internal code review do not certify that the application is free of vulnerabilities or meets every ASVS requirement.

## Repeatable checks

- Rust checks use Rust 1.94.0 and the committed Cargo.lock. Cargo audit 0.23.0 fetches the RustSec database and fails on advisories or warnings. Its JSON report identifies the database revision.
- Trivy 0.77.0 is installed from its official release with a committed SHA-256 checksum. The Linux ARM64 portal candidate and the exact Redis reference from both deployment templates are scanned separately, including OS and library packages. The build embeds Rust dependency metadata with cargo-auditable 0.7.8; an OS-only portal report fails the gate.
- Full vulnerability JSON, CycloneDX inventories, policy decisions and vulnerability-database metadata are retained as Actions artifacts, including on failure. Counts are package/advisory occurrences, not unique vulnerabilities or demonstrated exploits. Artifacts expire after 90 days; download release evidence before that date if longer retention is needed.
- Every HIGH/CRITICAL finding blocks the image gate unless its exact package version, OS version and advisory have a reviewed, expiring exception in `scripts/security/exceptions.json`. Available fixes cannot be waived as accepted risk. No blanket `--ignore-unfixed` suppression is used. Lower severities remain in the full reports.
- Exception prerequisites include the absence of MiniZip, systemd-homed, Archive::Tar's module package and the OpenRC HTTP service. Package or entrypoint changes require another review. The portal runs as UID/GID 10001, and the runtime build removes setuid/setgid bits.
- The publisher audits the locally built candidate before registry login or tag publication. It tags that same image, verifies its published config identity, matching version manifest and single-platform manifest, and records the image/config/source/report hashes. The separate build record is unsigned; it is not SLSA provenance or an external attestation. BuildKit index attestations remain disabled for the RouterOS deliverable.

Base images and tools are pinned, but apt repositories and advisory databases are deliberately refreshed. A later rebuild can therefore differ. Test and scan the resulting immutable digest rather than assuming byte-for-byte rebuild reproducibility.

## Initial inventory, 13 December 2026

Baseline source: `9900583cc687db90110768f523acd055845f9305`; portal v2.9.11 manifest: `sha256:f369b28d7120dfda9268721fea7f494fe4faa6ff2d32ccdfcf47e8113762be1d`.

Cargo audit found no advisories or warnings among 314 dependencies using RustSec revision `9af89d8dc6de67777f9d58b78106c8add835ea2b`. This is a point-in-time known-advisory check.

The original portal scan inventoried 91 Debian 12.15 packages and reported 272 occurrences: 1 critical, 24 high, 124 medium, 107 low and 16 unknown. It could not inventory the ordinary Rust binary. Available Debian updates covered glibc, util-linux, PAM, zstd and zlib; the runtime build now upgrades installed packages before installation. Replacement-image results and runtime acceptance must be recorded separately after the actual build.

The critical MiniZip finding is not applicable to Bookworm's zlib binaries, according to [Debian's package-specific assessment](https://security-tracker.debian.org/tracker/CVE-2023-45853). The image contains no separately packaged MiniZip. This assessment does not mean every scanner finding is a false positive.

The pinned Redis 8.2.13 Alpine image reported three high occurrences for one BusyBox advisory. Its inventory and configured entrypoint contain no OpenRC HTTP service. The [Alpine advisory](https://security.alpinelinux.org/vuln/CVE-2026-140044) concerns that service wrapper. Redis's current upstream tag resolves to the same digest, so re-pulling the tag would not upgrade BusyBox. The narrow exception retains the raw findings and requires another review by its expiry.

## Published v2.9.12 inventory

Source `0e75d3f710880b335d9885644ce46b50be91e550` was published by [run 49040463790](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/49040463790) as Linux ARM64 manifest `sha256:89df3ba39e1b4dc38beb2d682bd7218c482426a73fa5d95c28c6d353057ebbc2`, config `e9615d1cabfe20bedef934a1c760b16610cae999f839228d9ce19ae4dc1f06db`. Independent registry-byte hashing and a fresh scan of that immutable image agreed with the publisher identity and policy decision.

The new report inventories 91 OS packages and 224 Rust binary packages. Its 221 raw occurrences are 1 critical, 8 high, 99 medium, 97 low and 16 unknown. The nine high/critical occurrences are retained under six advisory IDs with exact package/version/OS exceptions expiring on 12 January 2027. MiniZip, systemd-homed and Archive::Tar findings have package-specific not-affected assessments; gzip, ACL and infocmp findings remain accepted risks without available Bookworm fixes. The image policy passes with zero unreviewed blocking occurrences, not zero scanner findings. The Redis report remains three raw high occurrences with its narrow not-affected assessment.

An OS/Rust inventory does not automatically cover every statically linked native C library. A bounded source review matched libsqlite3-sys 0.40.0's SQLite 3.54.1 amalgamation to the [official release](https://sqlite.org/releaselog/3_54_1.html) and checked the [SQLite CVE table](https://sqlite.org/cves.html). It also matched aws-lc-sys 0.47.0's AWS-LC 5.12.0 source to the upstream tag and reviewed the six published [AWS-LC advisories](https://github.com/aws/aws-lc/security/advisories), whose affected ranges precede that version. No applicable unresolved advisory was identified in those sources at review time. This manual check is narrower than a comprehensive native-code security audit.

The v2.9.12 runtime canary was rejected. Tunnel traffic, revocation and RouterOS API recovery passed, and a dedicated Redis outage failed closed. After that separate Redis instance restarted, however, portal readiness stayed degraded past the 60-second recovery deadline: the connection pool had no reconnect policy. The original canary endpoint and disposable account cleanup were verified after failure. Production stayed on v2.9.11 until the corrected v2.9.13 passed the repeated recovery, soak and production checks recorded below.

The follow-up source uses an explicit reconnect policy shared by startup and the real Redis fixture: unlimited background attempts, exponential delay capped at three seconds, jitter, five-second command deadlines and a 256-entry per-connection command buffer. The isolated regression kills every original pooled connection by ID from a separate controller, then checks changed IDs on those same clients and the original signed-in session. That regression passed against a dedicated real Redis instance and in CI. It proves closed-socket reconnect without an application restart; actual service restart and empty-store recovery were checked separately on the published image below.

Residual gzip, infocmp and pathname-ACL findings remain accepted, time-limited risks where Bookworm has no fix and the portal does not invoke the affected operations. They must not be described as patched. The shared-library/module findings have separately documented package-specific applicability assessments.

## Source review scope

The internal review covers owner/client authorization, account identity and reuse, CSRF, session lifecycle, login limits, profile ownership, credential export, optional device certificates, error redaction and supply-chain workflows. The changes add regression coverage for credential downloads and client metadata completing after logout/account handoff, peer rate-limit retention after successful login, server-name matching in certificate profiles, certificate-required lifecycle mode, bounded streaming of RouterOS responses, logout-cookie rejection and readiness-probe coalescing.

Credential-bearing profiles are an explicit client request and contain a readable password. Previously downloaded files cannot be revoked by logging out; account revocation invalidates the credentials at the VPN server. The browser guards prevent a pending export from saving a former account's file after a view transition; they do not erase bytes already received by a client.

Per-device certificate lifecycle remains disabled by default. Its issuance requires a certificate-authenticated server. Do not enable it or claim immediate termination of an existing device tunnel without separate RouterOS/CRL and active-session acceptance. Password-only profiles remain the default.

## Recovery, runtime and remaining limits

- Real Redis integration checks use an exclusive disposable CI service, a random session namespace and specific-key cleanup. They never use a production Redis database. MemoryStore or mocked RESP behavior is not evidence of real Redis persistence/restart recovery; record actual restart and outage behavior under [#1084](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1084).
- The v2.9.13 image-bound recovery and 30-minute soak checks below used separate canary SQLite data, dedicated disposable Redis for faults, bounded sequential 15-second polling, predetermined thresholds and disposable users. Production Redis was not interrupted to create fault evidence. Future images need their own acceptance.
- SQLite backup/restore, key recovery, incompatible hardware recovery and power-loss behavior are separate acceptance boundaries. Track real isolated restore evidence under [#1049](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1049). A healthy running SQLite process does not prove a recoverable backup.
- RouterOS's configured image/config ID, health and served asset hashes are useful identity checks. They do not prove every running lower filesystem layer. The historical layer-cache association is not proved inert by a successful config-ID comparison. Preserve release-specific cache ownership and a tested stopped rollback copy; do not make a blanket root-filesystem integrity claim.
- Rollout helpers must bind the target router, unique release resources, source/image identity, current schema and fresh acceptance evidence. A prior successful run or matching resource name does not authorize deleting, reusing or promoting resources. Concurrent operators, time-of-check/time-of-use races and host/cache compromise remain limits of local automation.
- Review least-privilege RouterOS access and process/log/crash exposure privately. Never put credentials, exported profiles, private certificates, live router identifiers or raw environment dumps in public audit artifacts. No additional RouterOS identities or management permissions are required by the CI gates.
- Physical Apple client acceptance stays under [#1082](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1082).

Keep #200 open while its remaining acceptance work is unverified. Report completed checks and these limits separately.

## Accepted v2.9.13 image

The corrected source is `db32bd2d451a41d3eb18b7cb50eed43a813a788a` ([PR #1123](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/pull/1123)); [publisher 49045932566](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/49045932566) produced manifest `sha256:b5901ca1a033fb821e252b1137544b668fe292383b4fca3f94702c43e43ec3a1`, config `9a8a86825e5d6575dbeeb9fade737848721c8c21ee42602dee38a912a9d64d3e`. Independent hashing and a remote-image rescan passed. The 91 OS/224 Rust-package inventory and raw severity counts are unchanged from v2.9.12; the same nine reviewed high/critical occurrences remain visible, with zero unreviewed blockers.

This image passed real dedicated Redis restart and empty-store recovery, including preserved sessions after restart, 401 responses after session loss, relogin to the existing owner/client accounts and durable identity/profile generation after a portal restart. Readiness, login and protected exports failed closed during the outage. The original canary backend was restored and the disposable Redis was removed. RouterOS API interruption/recovery and tunnel/revocation checks also passed.

After those faults, the exact canary completed 1,800.006 seconds with 120 samples and 480 expected HTTP responses, no unexpected responses or container restarts, and a maximum request duration of 480.57 ms. Mean router CPU was 6.775%; sampled router RAM peaked at 42.978%, and container cgroup memory-current peaked at 86,618,112 bytes. This accounting includes cache and is not process RSS or a no-leak proof. The same image passed production profile download, real tunnel traffic, status, independently bracketed WAN counters, revocation and fresh reconnect rejection; deletion took 1.54 seconds. Public/direct TLS readiness and four tagged-source asset hashes passed. The temporary canary was removed, preserving the accepted production cache and stopped rollback. These checks do not prove power-loss recovery, every half-open network failure or running lower-layer integrity.
