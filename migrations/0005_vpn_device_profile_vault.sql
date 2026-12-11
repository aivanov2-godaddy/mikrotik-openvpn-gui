CREATE TABLE vpn_device_profile (
    device_id TEXT PRIMARY KEY NOT NULL
        REFERENCES vpn_device(id) ON DELETE CASCADE,
    nonce BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) BETWEEN 17 AND 262160),
    key_version INTEGER NOT NULL CHECK (key_version = 1),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TRIGGER vpn_device_profile_delete_on_revocation
AFTER UPDATE OF status ON vpn_device
WHEN NEW.status IN ('revoking', 'revoked') AND OLD.status <> NEW.status
BEGIN
    DELETE FROM vpn_device_profile WHERE device_id = NEW.id;
END;
