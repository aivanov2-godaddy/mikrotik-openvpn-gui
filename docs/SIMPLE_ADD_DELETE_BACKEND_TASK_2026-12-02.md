# Simple Add, Profile Download, and Delete Backend Work

**Date:** 2026-12-02  
**Scope:** Backend workflow contract for the simpler VPN user experience.  
**Status:** Implemented locally; awaiting integration with the UI and RouterOS profile-protection change.

## User workflow

The simple Add request needs a username and VPN password. Email is optional. The server supplies `Primary device`, direct `.ovpn` delivery, and the rationale `Operator requested VPN access` when those optional fields are omitted. The review response returns those canonical values and never returns either password.

For an existing RouterOS user, the same simple workflow can issue another profile through the existing `POST /api/users/{id}/profiles/preview` and `POST /api/users/{id}/profiles` routes. It defaults to `Primary device`, `.ovpn`, and `Operator requested profile issuance`; it does not need the VPN password or a user-entered private-key passphrase. Issuing a profile adds a new managed device and leaves existing profiles and certificates in place.

Simple Delete defaults its rationale to `Operator requested VPN access removal`. It still requires the exact username confirmation and a fresh review receipt before mutation. The UI can obtain the review automatically after its one visible confirmation.

## Review and mutation safeguards

- The canonical workflow (`simple` or `advanced`) is part of each Add, profile-issuance, and Delete review digest. A receipt from one workflow cannot authorize the other.
- Advanced callers keep the existing explicit email, device, rationale, and encrypted-profile behavior.
- Add, profile issuance, and Delete still re-read RouterOS state when applying the receipt. Existing per-user locks, one-use receipts, configuration checkpoints, and verified RouterOS read-backs remain in place.
- Delete keeps the existing order: disable the user, terminate and verify active sessions, revoke and verify managed certificates, delete and verify the user, then remove local metadata.
- Simple profile generation creates a fresh random internal passphrase immediately before provisioning and requests `profile_protection="plain"`. The value is not added to review data, responses, audit records, or metadata. Only the resulting profile is delivered.
- User creation retains the committed-state delivery boundary: a client disconnect after successful RouterOS and metadata provisioning cannot trigger compensating deletion.

## Integration boundary

This backend change calls the RouterOS adapter with `profile_protection="plain"` only for simple workflows. The base revision used for this isolated worktree does not yet expose that keyword. The paired RouterOS change must accept `plain` and `encrypted` protection modes and ensure that plain output contains an importable profile without a second password. Focused backend tests capture and assert the requested mode, then remove the keyword before delegating to the base adapter; they do not prove the base adapter produces a plain profile.

The UI must submit the same captured `workflow` and target in preview and apply. Add and profile download can perform their preview automatically. Delete can perform its preview after one visible confirmation while still supplying the exact target confirmation to the server. If input or target changes between preview and apply, the UI should abort rather than apply a different intent.

## Local verification

The following checks passed in the isolated worktree:

- `python -m py_compile app.py tests/test_app.py`
- `python -m unittest tests.test_app` — all 319 tests passed, including three new integration regressions for password-only Add, existing-user profile issuance, and simple Delete.
- The full app suite covers Add review binding and read-back, delivery disconnects, profile review and checkpoint safeguards, Delete verification and recovery, and application route/security behavior.

`ruff` was not installed in the active Python environment, so Ruff linting was not run. No RouterOS device, browser, production container, credential, PR, push, merge, or deployment was accessed or changed by this task.

## Files changed

- `app.py` — canonical workflow parsing, defaults, digest binding, ephemeral simple-profile passphrase handling, and profile-protection selection.
- `tests/test_app.py` — regression tests for the simple API contract and workflow-bound review behavior.
- `docs/SIMPLE_ADD_DELETE_BACKEND_TASK_2026-12-02.md` — this task record.
