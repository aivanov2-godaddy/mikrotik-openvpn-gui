# Candidate-bound security promotion evidence

The production promotion controller has a second, fail-closed gate after the
technical canary evidence passes. It reads the bounded issue-comment set twice,
compares the two scans and issue comment counts, and retains only marker-bearing records from [#200](https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui/issues/200)
through the authenticated GitHub CLI. It performs this check before resolving
registry digests or contacting RouterOS. A passing technical `promotion_eligible`
report alone does not authorize a production promotion.

The external review report stays in its access-controlled storage. Do not put
report contents, router addresses, credentials, private API output, or readiness
URLs in the public issue comment. The report reference must be a credential-free
HTTPS URL with no query or fragment. Its SHA-256 binds the comment to the
reviewed report. The promotion command also requires a private local copy of
that report and verifies the file's SHA-256 against the comment before any
registry or RouterOS operation. The controller does not print the path or
report contents.

## External scoped ASVS review comment

An independent reviewer posts this marker followed by one JSON object. The
`assurance_matrix_sha256` value binds the review to the exact current matrix in
[`SECURITY_ASSURANCE.md`](SECURITY_ASSURANCE.md): normalize line endings to LF,
select the table beginning with `| ASVS 5.0.0 control | Status | Scoped finding
and evidence |` through its final row, and hash the UTF-8 bytes of those lines
joined by LF without a trailing LF. The expected digest is
`sha256:af815925222a85e6b7fd015078cdf4f208ec04060474c10525d6c803488fa37b`.
The promotion validator pins this value in source and tests it against the
document, so changing the matrix requires an explicit reviewed update. Version 1
records lack that binding and cannot satisfy the gate. Publish new, unedited
version 2 records after reviewing the pinned matrix; do not edit earlier records.
Run the promotion controller from a clean, merged checkout with its required
checks passing. The pinned source constant defines the accepted matrix; the
controller does not derive trust from an edited local document at invocation.

```text
<!-- vpn-gui-external-asvs-review:v2 -->
{
  "schema": "vpn-gui-external-asvs-review-v2",
  "candidate_digest": "sha256:<64 lowercase hex digits>",
  "asvs_version": "5.0",
  "scope": "mikrotik-openvpn-gui-single-router",
  "review_status": "complete",
  "independent": true,
  "reviewed_requirement_count": 43,
  "assurance_matrix_sha256": "sha256:af815925222a85e6b7fd015078cdf4f208ec04060474c10525d6c803488fa37b",
  "reviewed_at": "<RFC 3339 timestamp>",
  "expires_at": "<RFC 3339 timestamp, at most 90 days after review>",
  "report_sha256": "sha256:<64 lowercase hex digits>",
  "report_reference": "https://<access-controlled-report-location>/<path>",
  "unresolved_findings": [
    {"id": "<finding identifier>", "severity": "moderate"}
  ]
}
```

The comment must be authored by a GitHub `User` outside the repository owner's
and member associations. An external collaborator may review if they affirm
independence in the record. The declared coverage count is pinned to
the current matrix's 43 unique ASVS requirements. Critical and high unresolved
findings block promotion. Finding IDs must be unique, and only the `critical`,
`high`, `moderate`, and `low` severities are accepted.

## Owner residual-risk decision comment

The repository owner posts this marker and one JSON object after reviewing the
external report and its findings:

```text
<!-- vpn-gui-owner-risk-decision:v2 -->
{
  "schema": "vpn-gui-owner-risk-decision-v2",
  "candidate_digest": "sha256:<same candidate digest>",
  "assurance_matrix_sha256": "sha256:af815925222a85e6b7fd015078cdf4f208ec04060474c10525d6c803488fa37b",
  "decision": "accept",
  "decided_at": "<RFC 3339 timestamp>",
  "rationale": "<specific rationale and controls for residual risk>",
  "accepted_finding_ids": ["<every unresolved moderate/low finding ID>"]
}
```

The owner must accept exactly the unresolved moderate/low finding IDs; a
rejected, incomplete, or different-digest decision blocks promotion. Both
comments must be unedited and created within five minutes of their declared
timestamps. The review must not be expired, and the owner decision must fall
within the review's validity window. Duplicate candidate-bound records in the
scanned comments are treated as ambiguous and block promotion. Inconsistent
pagination, API errors, unavailable comment bodies, scan drift, more than 1,000
comments, or more than 100 marker-bearing records block promotion. The two scans
are not an atomic GitHub snapshot or concurrency lock; edits that occur and are
reverted between observations, or occur after the final observation, may not be
detected. The operator must prevent concurrent changes to the issue evidence
during the promotion decision.

The gate verifies authenticated GitHub account identity and record shape. It
does not independently perform or certify the ASVS review, validate a reviewer
employment history, or waive candidate-bound device, privacy, reliability, or
rollback acceptance. Issue #200 remains open until those separate requirements
are completed with evidence.
