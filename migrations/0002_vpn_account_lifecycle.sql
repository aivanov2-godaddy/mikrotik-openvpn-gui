ALTER TABLE vpn_account ADD COLUMN account_id TEXT NOT NULL DEFAULT '';
ALTER TABLE vpn_account ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('pending', 'active', 'revoking'));

UPDATE vpn_account SET account_id = lower(username) WHERE account_id = '';
CREATE UNIQUE INDEX vpn_account_account_id_idx ON vpn_account(account_id);
CREATE INDEX vpn_account_status_idx ON vpn_account(status);
