# Production Add User recovery — 2026-12-02

Production account creation and encrypted profile download passed an
authenticated browser retest at 19:13–19:20 UTC. Independent, strict-TLS RouterOS
readback confirmed that the approved disposable account persisted. This is
functional recovery evidence; the formal roadmap and release acceptance remain
incomplete.

## Source and publication

[PR #1057](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/pull/1057)
merged as `ed0925e589bb328842bbcc94962e6601430d3d67`. It defers automatic list
navigation while review, provisioning, or QR workflows are open, while live
counters, sessions, graphs, and router metrics continue updating. Profile delivery
now runs after provisioning commits, so a failed HTTP write cannot delete the
committed account or revoke its certificate. Separate delivery uncertainty is
audited without profile data or raw exception text.

The final PR head passed all required checks in
[CI #46934608818](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46934608818)
and [CodeQL #46934613396](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46934613396).
The merge commit passed
[CodeQL #46935273919](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46935273919).
Its separate main CI run
[#46935273885](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46935273885)
was cancelled; it is not recorded as passing.

[Publisher #46935273897](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/46935273897)
succeeded. The release manifest, ARM64 provenance and SPDX attestations were
verified against the exact source and publisher workflow. Immutable references:

- ARM64: `ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-ed0925e589bb328842bbcc94962e6601430d3d67-arm64@sha256:35674fb042835e50ed19016602ea4b85b380b36626565cd853e8aa80bd1ae6f3`
- AMD64: `ghcr.io/aivanov2-godaddy/mikrotik-openvpn-gui:sha-ed0925e589bb328842bbcc94962e6601430d3d67-amd64@sha256:e37bf94a0333bfe9e5d1faca687658655626cf1cd9e32f0399cd982d64d6a5d9`

## Operational repair and verification

Production was configured to the published immutable ARM64 reference during the
separately owner-authorized emergency recovery. Application bytes and revision
matched, and the functional retest passed; complete running-manifest proof
remains outstanding as described below. This occurred before formal canary
acceptance, and does not satisfy or waive the remaining release gates.

A second pre-write blocker was the existing Redis principal's legacy
event-publishing-only ACL. Publishing health did not establish permission to
acquire or validate review-coordination leases. The existing authentication
material was preserved. A private backup was verified before replacing the
permissions with explicit connection commands, an event-stream XADD-only
selector, and a selector restricted to the review-key namespace. The original
Redis image, persistent data, and credentials were retained. No RouterOS
administration account was created and no password was rotated.

After a controlled restart, the application verified actual lock
acquire/assert/renew/release and revision compare/advance operations. Attempts
to read the event stream, read unrelated keys, list ACLs, or read the stream
through Lua were denied. Uniquely owned diagnostic keys were cleaned up.

At 19:06 UTC, independent TLS Binary API and TLS REST point samples agreed:
production was healthy, its configured reference was pinned to the ARM64 digest
above, and its revision matched the source commit. Deployed application and
JavaScript bytes matched the source. These are point checks, not a soak.

The subsequent authenticated browser review/create/download completed without
manual refresh. The downloaded archive contained exactly one profile and passed
CRC and structural checks. Its private key was encrypted; the supplied
passphrase decrypted it, and the derived public key matched the client
certificate. The certificate chain verified for TLS client use and current
validity. An independent RouterOS fingerprint match was unique; the router
reported trust, positive remaining validity, and no revocation timestamp. All
13 archive/profile/certificate checks passed. Private reports and the profile
remain local; account identifiers, certificate fingerprints, credentials, router
addresses, and configuration paths are excluded from this public record.

## Health timeout and restart — 19:35–19:44 UTC

At 19:35 UTC, a fresh dual-API check classified production as unhealthy after a
timeout. At 19:39 UTC, in-container localhost health and readiness probes also
timed out. A SQLite quick-check passed before a controlled restart. The same
configured immutable production reference was restarted after an independent
read confirmed the stopped state.

At 19:43–19:44 UTC, direct in-container health and readiness returned HTTP 200;
readiness was `ready` at the expected revision. Fresh TLS REST and Binary API
reads then agreed that production was healthy. The strict running-manifest
collector still returned `runtime_manifest_digest_verified=false`. The restart
restored point health checks but did not identify the timeout's root cause or
establish sustained reliability. The successful 19:20 Add User browser and
profile verification remains valid as historical functional evidence.

## Remaining acceptance

The strict running-manifest collector still returns
`runtime_manifest_digest_verified=false` for production: RouterOS associates
one extra immutable layer record with the container that is absent from its
explicit ordered layer list. Separate diagnostics found that the image-config
digest and explicitly listed ordered layer digests match the published image.
That narrower evidence does not reconcile the extra record. The collector was
not weakened, and complete running-manifest proof remains outstanding.

The canary remains stopped on its old PR #894 image. No canary acceptance,
rollback rehearsal, 30-minute telemetry/resource window, or VPN connection using
the new profile was verified. The SQLite backup is an application snapshot, not
an encrypted RouterOS backup or isolated restore proof. Keep
[#1056](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/1056)
open for its remaining release acceptance, alongside #200, #785, #927, #1017,
#1019, #1049, and epic #205. Independent scoped ASVS review and the separate owner
residual-risk decision remain required. Multi-tenancy remains out of scope.
