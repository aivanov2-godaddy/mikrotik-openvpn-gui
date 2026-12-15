CREATE TABLE staff_admin (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('viewer', 'operator')),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    session_revision INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    updated_at INTEGER NOT NULL DEFAULT (unixepoch())
);

-- Disabled accounts still reserve their identities. An old VPN account must
-- never silently become an administrator or shadow an administrator login.
CREATE TRIGGER staff_identity_insert BEFORE INSERT ON staff_admin
WHEN EXISTS (SELECT 1 FROM owner_account WHERE email = NEW.email COLLATE NOCASE)
  OR EXISTS (SELECT 1 FROM vpn_account WHERE email = NEW.email COLLATE NOCASE OR username = NEW.email COLLATE NOCASE)
BEGIN SELECT RAISE(ABORT, 'portal_identity_reserved'); END;
CREATE TRIGGER staff_identity_update BEFORE UPDATE OF email ON staff_admin
WHEN EXISTS (SELECT 1 FROM owner_account WHERE email = NEW.email COLLATE NOCASE)
  OR EXISTS (SELECT 1 FROM vpn_account WHERE email = NEW.email COLLATE NOCASE OR username = NEW.email COLLATE NOCASE)
BEGIN SELECT RAISE(ABORT, 'portal_identity_reserved'); END;
CREATE TRIGGER vpn_staff_identity_insert BEFORE INSERT ON vpn_account
WHEN EXISTS (SELECT 1 FROM staff_admin WHERE email = NEW.email COLLATE NOCASE OR email = NEW.username COLLATE NOCASE)
BEGIN SELECT RAISE(ABORT, 'portal_identity_reserved'); END;
CREATE TRIGGER vpn_staff_identity_update BEFORE UPDATE OF email, username ON vpn_account
WHEN EXISTS (SELECT 1 FROM staff_admin WHERE email = NEW.email COLLATE NOCASE OR email = NEW.username COLLATE NOCASE)
BEGIN SELECT RAISE(ABORT, 'portal_identity_reserved'); END;
CREATE TRIGGER owner_staff_identity_insert BEFORE INSERT ON owner_account
WHEN EXISTS (SELECT 1 FROM staff_admin WHERE email = NEW.email COLLATE NOCASE)
BEGIN SELECT RAISE(ABORT, 'portal_identity_reserved'); END;
CREATE TRIGGER owner_staff_identity_update BEFORE UPDATE OF email ON owner_account
WHEN EXISTS (SELECT 1 FROM staff_admin WHERE email = NEW.email COLLATE NOCASE)
BEGIN SELECT RAISE(ABORT, 'portal_identity_reserved'); END;

-- Preserve the audit ledger and all event IDs while adding real staff roles.
ALTER TABLE portal_audit_event RENAME TO portal_audit_event_before_staff;
CREATE TABLE portal_audit_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 254),
    actor_role TEXT NOT NULL CHECK (actor_role IN ('owner', 'operator', 'viewer', 'client', 'unknown')),
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'rate_limited')),
    metadata TEXT CHECK (metadata IS NULL OR length(metadata) <= 512),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO portal_audit_event SELECT * FROM portal_audit_event_before_staff;
UPDATE sqlite_sequence SET seq=MAX(seq,COALESCE((SELECT seq FROM sqlite_sequence WHERE name='portal_audit_event_before_staff'),0)) WHERE name='portal_audit_event';
INSERT INTO sqlite_sequence(name,seq) SELECT 'portal_audit_event',seq FROM sqlite_sequence WHERE name='portal_audit_event_before_staff' AND NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='portal_audit_event');
DROP TABLE portal_audit_event_before_staff;
CREATE INDEX portal_audit_event_created_id ON portal_audit_event(created_at DESC, id DESC);
CREATE INDEX portal_audit_event_action_id ON portal_audit_event(action, id DESC);
CREATE INDEX portal_audit_event_outcome_id ON portal_audit_event(outcome, id DESC);
