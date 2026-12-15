# Runtime layers for the v2.10.1 hotfix

Default Docker builds still start from the pinned Debian base and update runtime
packages. All builds strip executable symbols while explicitly preserving and
comparing the cargo-auditable `.dep-v0` section. The final image must still pass
the Rust binary inventory, vulnerability policy and actual-entrypoint smoke.
The smoke sets `LD_BIND_NOW=1` to exercise dynamic symbol resolution.

The v2.10.1 publishing job alone may reuse the exact audited v2.10.0 runtime
digest. It verifies its ARM64 configuration/source identity and that every base
layer remains an identical prefix of the candidate. Dependencies, static assets,
migrations and entrypoint must be unchanged from the fixed baseline commit.
The build accepts only that exact base for runtime reuse and rechecks UID/GID and
ownership. The newly compiled stripped binary replaces the old executable in
the merged filesystem; the inherited layer still contains the previous bytes.

This keeps a binary-only patch small enough for storage-constrained deployments
without refreshing an otherwise unchanged package layer. It does not exempt any
dependency or image finding: the exact candidate is scanned and exercised before
publication, and the reuse receipt is retained with the release evidence. Future
tags return to the normal fresh-runtime build. Operators must measure missing
layers and actual free storage before pulling an update.
