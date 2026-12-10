CREATE TABLE owner_account (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE vpn_account (
    username TEXT PRIMARY KEY COLLATE NOCASE,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    routeros_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE vpn_device (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES vpn_account(username) ON DELETE CASCADE,
    device_name TEXT NOT NULL,
    certificate_id TEXT NOT NULL UNIQUE,
    certificate_fingerprint TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX vpn_device_username_idx ON vpn_device(username);
