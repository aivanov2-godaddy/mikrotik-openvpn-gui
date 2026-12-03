# Add User release and production checkpoint — 2026-12-03

This checkpoint distinguishes the published source fix, canary observations, and
production state. It does not claim that production Add User is fixed or that
the single-router roadmap is complete.

## Source and immutable publication

PR #1066 simplified Add, direct profile download, and Delete. PR #1067 corrected
certificate inventory handling for Delete review. PR #1068 waits for the exact
user's closing RouterOS session before completing deletion. They are merged;
PR #1068's merge commit is
`6c7a695c4d9adc2a164df43323c6c055ca040801`. Its final main CI run
[#47019693246](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/47019693246),
CodeQL run #47019692751, and publisher
[#47019693269](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/actions/runs/47019693269)
passed. Publisher and architecture-specific OCI evidence bind the source to
ARM64 digest
`sha256:8eee4888d5834be2a52244b017aed6756ad8c8ee973a2d01f16ff9b92b7c7590`.
PR #1059 later merged the exact-source ASVS matrix binding at main commit
`f9c8d0217c02444a82e8ea8cb453bf9822356d9b`; it does not supply an independent
ASVS review or close issue #200.

## Canary evidence and limits

Issue #1065 records canary Add and direct `.ovpn` download, inline key/certificate
matching, successful client tunnel/traffic, and live dashboard connection
updates during the #1066 rollout. Its later comments record the Delete review
fix and that a connected-user deletion needed exact-session clearance; #1068
adds that wait. These observations are useful functional evidence, but they do
not by themselves prove the full #1068 workflow after the final image was
installed.

A private RouterOS report collected at 03:36 UTC on December 3 reported that
canary was configured to the #1068 ARM64 digest and that the RouterOS image-id
matched the published config digest; its container health field was healthy.
The report's top-level phase verification was false. A strict-TLS direct-origin
probe at 03:37 UTC returned HTTP 200 from canary and production `/healthz` and
`/readyz`. That point probe did not exercise the Cloudflare edge, prove full
runtime manifest/layer ownership, establish a soak, or test Add, connected
Delete, and rejected reconnect together on the final image.

## Production state observed in this session

Production remains on PR #1057 revision
`ed0925e589bb328842bbcc94962e6601430d3d67` and immutable ARM64 digest
`sha256:35674fb042835e50ed19016602ea4b85b380b36626565cd853e8aa80bd1ae6f3`.
The production dashboard listed four existing users and exposed the Add User
form. The form was opened and closed without submitting it. Existing account
presence is not proof of a new create operation.

The dashboard initially displayed a cached green six-check health summary.
After the read-only **Refresh checks** action, all six checks were unavailable;
the dashboard marked the previous result stale and reported that its session
had expired and was reconnecting. This does not identify whether the cause was
an expired dashboard session or a live RouterOS/API failure. It does mean the
cached green result is not current health evidence. The earlier direct-origin
HTTP 200 results remain point-in-time evidence only.

The new Add/Delete source has not been installed on production. Therefore the
user-creation failure is **not verified fixed in production**. No account,
profile, RouterOS configuration, credential, Redis setting, proxy/NAT rule, or
production container was changed during this session.

## Latest authenticated production UI recheck — 2026-12-03 about 16:19 UTC

The authenticated production VPN Users page still opens the older Add form. It
requires a separate **Private-key passphrase** in addition to the VPN password
and offers Review QR / Review ZIP actions. The form was opened for inspection
and closed without submitting it. This directly confirms that the simplified
username/password Add workflow present in current `main` is not visible in the
production UI. It does not show whether an Add request succeeds or fails, since
no request was submitted.

The production dashboard listed existing users, marked connection statuses
delayed, showed zero active connections, and displayed a last RouterOS status
timestamp of `2026-12-03 04:32` without a timezone. A read-only WinBox view of
PPP Active Connections also showed an empty table (zero entries) at about
16:18 UTC. These are point observations; the dashboard status timestamp is
stale, and there was no active disposable VPN client for client-bound checks.

The WinBox session was connected to the RB5009 on RouterOS 7.25.2 with Safe
Mode displayed. Only the PPP and container views were opened; no terminal
command was run and no RouterOS, container, account, profile, or production
state was changed. Do not treat these GUI observations as the strict
candidate-bound API / manifest evidence required by #1064 or as the live
acceptance window required by #1065/#200.

## Remaining gates

- Issue #1065 remains open until the exact deployed basic Add flow, direct
  importable profile, real client connection/traffic, live update, Delete, and
  rejected reconnect are accepted on the candidate and then production.
- Issue #1064 remains open for complete, strict RouterOS running-manifest/layer
  identity proof.
- Issue #200 remains open for candidate-bound live-session and independent
  security assurance evidence, plus the required owner risk decision.
- Production rollout also requires fresh verified backup/restore evidence,
  target-bound readiness, isolation, rollback proof, and a passing acceptance
  window. The production dashboard session must be restored before authenticated
  functional checks can continue.

Production must remain on its current immutable image until these accepted
promotion requirements are met. Publication and point health are not deployment
acceptance.

## Later read-only RouterOS point check — 2026-12-03

A new certificate-verified Binary API point read and independent REST point read used the previously verified RouterOS REST endpoint. The repository's normalized parity comparator found matching resource values within tolerance, identical canary/production container records, and matching active-session counts. Both containers reported healthy lifecycle state and a `good` healthcheck in the point snapshots. No disposable VPN client session was observed. This is not a soak or client acceptance result.

The full running OCI manifest was not verified for either container. Production remains on its earlier release; this checkpoint does not claim that the new basic Add/download/Delete workflow is live there. The dashboard health refresh expired the application session, so its cached checks are stale. No RouterOS or production state was changed.

The 30-minute collector is being rerun with the verified REST port/path. Its final window result is not included here until collection completes.
