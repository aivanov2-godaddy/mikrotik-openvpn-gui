ALTER TABLE vpn_account ADD COLUMN password_update_pending INTEGER NOT NULL DEFAULT 0
    CHECK (password_update_pending IN (0, 1));
