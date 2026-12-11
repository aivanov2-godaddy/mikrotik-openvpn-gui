CREATE TABLE vpn_device_issuance_material (
    device_id TEXT PRIMARY KEY NOT NULL
        REFERENCES vpn_device(id) ON DELETE CASCADE,
    operation_id TEXT NOT NULL,
    csr_pem TEXT NOT NULL CHECK (length(csr_pem) BETWEEN 1 AND 8192),
    nonce BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) BETWEEN 17 AND 8208),
    key_version INTEGER NOT NULL CHECK (key_version = 1),
    sign_requested INTEGER NOT NULL DEFAULT 0 CHECK (sign_requested IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TRIGGER vpn_device_issuance_material_delete_on_transition
AFTER UPDATE OF status ON vpn_device
WHEN OLD.status = 'pending' AND NEW.status <> 'pending'
BEGIN
    DELETE FROM vpn_device_issuance_material WHERE device_id = NEW.id;
END;
