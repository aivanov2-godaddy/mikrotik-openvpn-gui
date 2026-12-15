-- Organizational metadata only: no PPP profile or RouterOS policy is changed.
CREATE TABLE vpn_user_group (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE CHECK (length(trim(name)) BETWEEN 1 AND 64),
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE vpn_user_metadata (
    account_id TEXT PRIMARY KEY REFERENCES vpn_account(account_id) ON DELETE CASCADE,
    group_id TEXT REFERENCES vpn_user_group(id) ON DELETE SET NULL,
    notes TEXT NOT NULL DEFAULT '' CHECK (length(notes) <= 2000),
    revision INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE INDEX vpn_user_metadata_group_idx ON vpn_user_metadata(group_id, account_id);
