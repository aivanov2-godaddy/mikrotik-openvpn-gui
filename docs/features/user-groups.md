# User groups and notes

Groups organize portal-managed VPN users. An account can belong to one primary
group, or remain ungrouped. Group membership and notes are stored in the portal's
persistent database. Creating, renaming or deleting a group does not change any
RouterOS profile, policy, account or active VPN connection.

Owners create, rename and delete up to 100 groups. Group names accept up to 64
characters and must be unique (ASCII case-insensitive). Operators and owners can
change a user's group and notes in Edit. Viewers can read and search this
operational metadata. Clients cannot read groups or notes.

Notes accept up to 2,000 characters, including line breaks and tabs, and are plain
text. Never store passwords, profile files or other secrets in notes. Search is
a literal contains search over username, email, group name and notes; ASCII
letters are case-insensitive. Characters such as `%` and `_` are matched
literally. Lists use keyset pagination of at most 100 users per request, and only
include active portal-managed account records.

The immutable account ID binds notes and membership to the original account.
Deleting the account cascades its organizational metadata; recreating the same
username starts without the predecessor's notes or group. Edit requests must
include both the expected account ID and metadata revision. A stale dialog is
rejected instead of overwriting newer edits. Removing a group preserves notes,
clears membership and increments affected metadata revisions.

Use the existing batch preview and explicit Apply workflow to assign an access
policy to selected members of a group. Review a maximum of 25 accounts per batch.
Group membership does not automatically apply, inherit, or continually enforce a
policy; changing membership leaves the user's assigned PPP profile unchanged.

Group and note changes are recorded atomically with their audit event. Audit
metadata contains only whether notes or membership changed, not the note text.
Staff permissions are checked again after acquiring the shared lifecycle lock,
so a queued operation cannot write after its operator account is revoked.
