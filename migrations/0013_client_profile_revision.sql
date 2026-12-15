ALTER TABLE vpn_account ADD COLUMN profile_revision TEXT NOT NULL DEFAULT '';

UPDATE vpn_account SET profile_revision = lower(hex(randomblob(16)));

CREATE TRIGGER vpn_account_profile_revision_insert
AFTER INSERT ON vpn_account WHEN NEW.profile_revision = ''
BEGIN
    UPDATE vpn_account SET profile_revision = lower(hex(randomblob(16)))
    WHERE account_id = NEW.account_id;
END;

CREATE TRIGGER vpn_account_profile_revision_password
AFTER UPDATE OF password_hash ON vpn_account
WHEN OLD.password_hash <> NEW.password_hash
BEGIN
    UPDATE vpn_account SET profile_revision = lower(hex(randomblob(16)))
    WHERE account_id = NEW.account_id;
END;
