# Owner security, policies, bulk actions and onboarding

This batch implements issues #1156, #1157, #1158 and #1159. Orbit remains the
default appearance. No access policies or authenticators are installed at startup.

## Delivery order and acceptance

1. Owner Security: optional origin-bound passkeys with user verification,
   password reauthentication, hashed single-use recovery codes and revocable
   portal sessions. Existing password login remains available. The owner enrolls
   their own authenticator; deployment never registers a key or generates their
   recovery codes automatically. Old owner sessions require a fresh sign-in.
2. Policies: explicit network-base selection, portal-owned PPP profiles,
   verified speed/session limits, drift detection and guarded deletion. Existing
   users are unchanged until the owner assigns a policy. Limits apply on the next
   VPN connection. Pending or drifted policies cannot be newly assigned.
3. Bulk actions: read-only previews for up to 25 users, immutable target binding,
   sequential existing mutation endpoints and per-row results. CSV credentials
   are not echoed or persisted as plans. No mass-delete action is provided.
4. Onboarding: platform-specific import steps, manual platform selection and
   non-secret profile freshness markers scoped to an account and browser. A
   downloaded file is not proof of import or a successful VPN connection.

## Validation and release boundary

Tests cover virtual WebAuthn registration/login and failure paths, recovery-code
single use, session revocation, policy ownership/readback, CSV and account races,
and stale browser callbacks. The virtual authenticator is a test-only dependency;
it is never used for real owner enrollment. Physical Apple-device acceptance and
spare-router recovery work remain separate existing issues.

Keep raw dependency and image findings. An inactive optional lockfile entry is
not proof that its code is in the executable; any such assessment must retain the
raw finding and verify the active dependency graph rather than ignoring an
advisory globally. Publication and runtime checks remain required.

Migrations 0011–0013 add persistent tables and a profile revision column/trigger.
Before a production upgrade, preserve a stopped, consistent data copy and verify
the copied SQLite data. Stage/migrate a separate data volume; retain the old image
and its unchanged data volume for rollback. Do not start an old binary against a
database containing newer migrations. Restore tests on production RouterOS are
outside this batch.
