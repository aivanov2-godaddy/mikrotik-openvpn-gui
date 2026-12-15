# Locked dependency audit assessment

The full `Cargo.lock` audit remains enabled with `cargo audit --deny warnings
--json`. CI retains the complete raw report, exit status, Cargo active inventory,
corroborating metadata and a separate policy receipt. Every vulnerability and
every unreviewed warning blocks the release.

## Inactive Chrono maintenance warning

[RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)
reports Chrono as unmaintained, with no patched version. The new WebAuthn library
uses `serde_with` 3.25.0, whose `std` and `alloc` features forward weak optional
Chrono features. Chrono's adapter is disabled in this application.

[Cargo issue 10801](https://github.com/rust-lang/cargo/issues/10801) documents
disabled weak optional dependencies being retained in `Cargo.lock`. The pinned
Cargo 1.94.0 also includes Chrono in `cargo metadata`'s resolve graph despite the
adapter being disabled. Metadata node presence therefore does not establish
compiled dependency use.

The complete active inventory is captured with:

```sh
cargo +1.94.0 tree --locked --all-features --target all \
  --edges normal,build,dev --prefix none --format '{p}' --color never
```

For the reviewed source graph on 15 December 2026 this contains 369 distinct
package identities, with no Chrono package. Names, versions, registry sources and
registry checksums are bound to `Cargo.lock` and corroborating metadata. Local
workspace paths are excluded from the canonical digest so clones remain portable.
The reviewed digest is stored in
[`locked-dependency-exceptions.json`](../../scripts/security/locked-dependency-exceptions.json).
Any missing, additional, changed or newly active package changes that digest and
requires a fresh assessment; CI never approves a new inventory automatically.

## Conditions and limits

`scripts/security/check-locked-audit.py` allows only the exact unmaintained
`RUSTSEC-2026-0543` finding for registry Chrono 0.4.46 with its pinned checksum,
when all of the following hold:

- The raw audit has no vulnerabilities, hidden ignores, platform/severity filters,
  command errors or other warning findings. Exit 1 must correspond to this exact
  denied maintenance warning; other nonzero command exits fail.
- The complete all-feature/all-target Cargo tree succeeds, parses strictly,
  contains the required workspace/WebAuthn packages and matches the reviewed
  canonical identity digest. Active Chrono fails even if the configured digest is
  changed to include it.
- The sole locked parent is the exact registry `serde_with` 3.25.0 checksum.
  Metadata proves its `chrono_0_4` declaration is optional, default features are
  disabled, enabled parent features do not activate it, and the expected weak
  forwarding declarations exist.
- The input lock bytes have the same SHA-256 before and after the commands and
  match the checker input. The raw report covers the whole lock package count.
- The assessment date precedes **15 January 2027 UTC**. The condition expires at
  the start of that date and cannot be extended by changing the JSON alone.

Malformed, empty, incomplete or changed evidence fails closed. The policy does not
remove a finding from the raw report or add a Cargo advisory ignore. The receipt
records the maintenance assessment and the hashes of all supplied evidence.
Independent image/SBOM vulnerability gates still inspect the exact compiled
runtime. This assessment gives no exception to any present or future Chrono
vulnerability, active use, different version, different parent or different
advisory.

The unit tests cover active Chrono despite a rebound digest, expiry, command
failures, hidden filters, malformed reports, inventory omissions, lock changes,
changed optional-feature declarations, other warnings and every vulnerability.
