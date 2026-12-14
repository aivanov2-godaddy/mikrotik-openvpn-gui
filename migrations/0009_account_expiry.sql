ALTER TABLE vpn_account ADD COLUMN expires_at INTEGER CHECK (expires_at IS NULL OR expires_at BETWEEN 1 AND 253402300799);
ALTER TABLE vpn_account ADD COLUMN expiry_enforced_at INTEGER;
CREATE INDEX vpn_account_expiry_idx ON vpn_account(expires_at) WHERE expires_at IS NOT NULL;
