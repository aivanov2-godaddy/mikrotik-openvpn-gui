CREATE TABLE vpn_device_lifecycle (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES vpn_account(account_id) ON DELETE CASCADE,
    device_name TEXT NOT NULL,
    certificate_id TEXT NOT NULL UNIQUE,
    certificate_fingerprint TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('pending', 'active', 'revoking', 'revoked')),
    operation_id TEXT UNIQUE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TEXT
);

INSERT INTO vpn_device_lifecycle (
    id, account_id, device_name, certificate_id, certificate_fingerprint,
    status, created_at, updated_at
)
SELECT d.id, a.account_id, d.device_name, d.certificate_id,
       d.certificate_fingerprint, 'active', d.created_at, d.created_at
FROM vpn_device AS d
JOIN vpn_account AS a ON a.username = d.username COLLATE NOCASE;

DROP TABLE vpn_device;
ALTER TABLE vpn_device_lifecycle RENAME TO vpn_device;

CREATE INDEX vpn_device_account_id_idx ON vpn_device(account_id);
CREATE INDEX vpn_device_status_idx ON vpn_device(status);
