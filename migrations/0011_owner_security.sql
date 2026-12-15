CREATE TABLE owner_passkey (
    id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    passkey_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
);
CREATE TABLE owner_security_challenge (
    id TEXT PRIMARY KEY,
    binding_hash TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'authenticate')),
    payload TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX owner_security_challenge_expiry ON owner_security_challenge(expires_at);
CREATE TABLE owner_recovery_code (
    code_hash TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL
);
CREATE TABLE owner_portal_session (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    device_label TEXT NOT NULL,
    auth_method TEXT NOT NULL,
    authenticator_id TEXT,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX owner_portal_session_expiry ON owner_portal_session(expires_at);
