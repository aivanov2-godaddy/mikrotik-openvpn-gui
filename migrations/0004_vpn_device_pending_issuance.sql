CREATE TABLE vpn_device_lifecycle_v4 (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES vpn_account(account_id) ON DELETE CASCADE,
    device_name TEXT NOT NULL,
    certificate_id TEXT UNIQUE,
    certificate_fingerprint TEXT,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'active', 'revoking', 'revoked')),
    operation_id TEXT UNIQUE,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TEXT,
    CHECK ((certificate_id IS NULL) = (certificate_fingerprint IS NULL)),
    CHECK (status = 'pending' OR certificate_id IS NOT NULL),
    CHECK (status <> 'pending' OR operation_id IS NOT NULL),
    CHECK (
        (status = 'revoked' AND revoked_at IS NOT NULL)
        OR (status <> 'revoked' AND revoked_at IS NULL)
    )
);

INSERT INTO vpn_device_lifecycle_v4 (
    id, account_id, device_name, certificate_id, certificate_fingerprint,
    status, operation_id, created_at, updated_at, revoked_at
)
SELECT
    id, account_id, device_name, certificate_id, certificate_fingerprint,
    CASE
        WHEN status = 'revoked' AND revoked_at IS NULL THEN 'revoking'
        ELSE status
    END,
    CASE
        WHEN operation_id IS NOT NULL THEN operation_id
        WHEN status = 'pending' OR (status = 'revoked' AND revoked_at IS NULL)
            THEN 'legacy-' || lower(hex(randomblob(16)))
        ELSE NULL
    END,
    created_at, updated_at,
    CASE WHEN status = 'revoked' THEN revoked_at ELSE NULL END
FROM vpn_device;

DROP TABLE vpn_device;
ALTER TABLE vpn_device_lifecycle_v4 RENAME TO vpn_device;

CREATE INDEX vpn_device_account_id_idx ON vpn_device(account_id);
CREATE INDEX vpn_device_status_idx ON vpn_device(status);
