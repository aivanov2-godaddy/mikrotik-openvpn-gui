CREATE TABLE management_api_token (
 id TEXT PRIMARY KEY CHECK(length(id)=32),
 name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
 prefix TEXT NOT NULL,
 token_hash TEXT NOT NULL UNIQUE CHECK(length(token_hash)=64),
 scopes_json TEXT NOT NULL CHECK(length(scopes_json)<=2048),
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 revoked_at INTEGER,
 last_used_at INTEGER,
 request_count INTEGER NOT NULL DEFAULT 0 CHECK(request_count>=0),
 rate_window_started_at INTEGER NOT NULL DEFAULT 0,
 rate_window_count INTEGER NOT NULL DEFAULT 0 CHECK(rate_window_count>=0)
);

-- Preserve audit IDs, rows, indexes and the deleted-row AUTOINCREMENT high water.
ALTER TABLE portal_audit_event RENAME TO portal_audit_event_before_api;
CREATE TABLE portal_audit_event (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 254),
 actor_role TEXT NOT NULL CHECK(actor_role IN ('owner','operator','viewer','client','api','unknown')),
 action TEXT NOT NULL,
 target TEXT,
 outcome TEXT NOT NULL CHECK(outcome IN ('success','failure','rate_limited')),
 metadata TEXT CHECK(metadata IS NULL OR length(metadata)<=512),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT INTO portal_audit_event SELECT * FROM portal_audit_event_before_api;
UPDATE sqlite_sequence SET seq=MAX(seq,COALESCE((SELECT seq FROM sqlite_sequence WHERE name='portal_audit_event_before_api'),0)) WHERE name='portal_audit_event';
INSERT INTO sqlite_sequence(name,seq) SELECT 'portal_audit_event',seq FROM sqlite_sequence WHERE name='portal_audit_event_before_api' AND NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='portal_audit_event');
DROP TABLE portal_audit_event_before_api;
CREATE INDEX portal_audit_event_created_id ON portal_audit_event(created_at DESC,id DESC);
CREATE INDEX portal_audit_event_action_id ON portal_audit_event(action,id DESC);
CREATE INDEX portal_audit_event_outcome_id ON portal_audit_event(outcome,id DESC);
