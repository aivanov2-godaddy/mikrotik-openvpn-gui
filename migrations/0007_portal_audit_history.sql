CREATE TABLE portal_audit_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL CHECK (length(actor) BETWEEN 1 AND 254),
    actor_role TEXT NOT NULL CHECK (actor_role IN ('owner', 'client', 'unknown')),
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'rate_limited')),
    metadata TEXT CHECK (metadata IS NULL OR length(metadata) <= 512),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX portal_audit_event_created_id ON portal_audit_event(created_at DESC, id DESC);
CREATE INDEX portal_audit_event_action_id ON portal_audit_event(action, id DESC);
CREATE INDEX portal_audit_event_outcome_id ON portal_audit_event(outcome, id DESC);
