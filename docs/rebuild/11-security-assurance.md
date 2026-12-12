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

Residual gzip, infocmp and pathname-ACL findings remain accepted, time-limited risks where Bookworm has no fix and the portal does not invoke the affected operations. They must not be described as patched. The shared-library/module findings have separately documented package-specific applicability assessments.

## Source review scope

The internal review covers owner/client authorization, account identity and reuse, CSRF, session lifecycle, login limits, profile ownership, credential export, optional device certificates, error redaction and supply-chain workflows. The changes add regression coverage for credential downloads and client metadata completing after logout/account handoff, peer rate-limit retention after successful login, server-name matching in certificate profiles, certificate-required lifecycle mode, bounded streaming of RouterOS responses, logout-cookie rejection and readiness-probe coalescing.

Credential-bearing profiles are an explicit client request and contain a readable password. Previously downloaded files cannot be revoked by logging out; account revocation invalidates the credentials at the VPN server. The browser guards prevent a pending export from saving a former account's file after a view transition; they do not erase bytes already received by a client.

Per-device certificate lifecycle remains disabled by default. Its issuance requires a certificate-authenticated server. Do not enable it or claim immediate termination of an existing device tunnel without separate RouterOS/CRL and active-session acceptance. Password-only profiles remain the default.

## Recovery, runtime and remaining limits

- Real Redis integration checks use an exclusive disposable CI service, a random session namespace and specific-key cleanup. They never use a production Redis database. MemoryStore or mocked RESP behavior is not evidence of real Redis persistence/restart recovery; record actual restart and outage behavior under [#1084](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1084).
- A measured 30-minute canary soak, RouterOS API interruption/recovery and resource impact need explicit image-bound evidence. Use separate canary SQLite data and Redis, bounded sequential 15-second polling, predetermined thresholds and only disposable users. Do not interrupt production services to create fault evidence.
- SQLite backup/restore, key recovery, incompatible hardware recovery and power-loss behavior are separate acceptance boundaries. Track real isolated restore evidence under [#1049](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1049). A healthy running SQLite process does not prove a recoverable backup.
- RouterOS's configured image/config ID, health and served asset hashes are useful identity checks. They do not prove every running lower filesystem layer. The historical layer-cache association is not proved inert by a successful config-ID comparison. Preserve release-specific cache ownership and a tested stopped rollback copy; do not make a blanket root-filesystem integrity claim.
- Rollout helpers must bind the target router, unique release resources, source/image identity, current schema and fresh acceptance evidence. A prior successful run or matching resource name does not authorize deleting, reusing or promoting resources. Concurrent operators, time-of-check/time-of-use races and host/cache compromise remain limits of local automation.
- Review least-privilege RouterOS access and process/log/crash exposure privately. Never put credentials, exported profiles, private certificates, live router identifiers or raw environment dumps in public audit artifacts. No additional RouterOS identities or management permissions are required by the CI gates.
- Physical Apple client acceptance stays under [#1082](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1082).

Keep #200 open while its remaining acceptance work is unverified. Report completed checks and these limits separately.
