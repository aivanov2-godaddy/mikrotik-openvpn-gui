-- Bot credentials stay in a private file mount, never this database.
CREATE TABLE telegram_notification_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0,1)),
    chat_id TEXT,
    recipient_username TEXT,
    router_alerts INTEGER NOT NULL DEFAULT 1 CHECK (router_alerts IN (0,1)),
    storage_alerts INTEGER NOT NULL DEFAULT 1 CHECK (storage_alerts IN (0,1)),
    certificate_alerts INTEGER NOT NULL DEFAULT 1 CHECK (certificate_alerts IN (0,1)),
    account_expiry_alerts INTEGER NOT NULL DEFAULT 1 CHECK (account_expiry_alerts IN (0,1)),
    storage_min_mib INTEGER NOT NULL DEFAULT 64 CHECK (storage_min_mib BETWEEN 64 AND 4096),
    certificate_days INTEGER NOT NULL DEFAULT 30 CHECK (certificate_days BETWEEN 1 AND 90),
    account_expiry_days INTEGER NOT NULL DEFAULT 7 CHECK (account_expiry_days BETWEEN 1 AND 30),
    cooldown_minutes INTEGER NOT NULL DEFAULT 360 CHECK (cooldown_minutes BETWEEN 15 AND 1440),
    generation INTEGER NOT NULL DEFAULT 1,
    pair_not_before INTEGER NOT NULL DEFAULT 0,
    test_not_before INTEGER NOT NULL DEFAULT 0,
    delivery_not_before INTEGER NOT NULL DEFAULT 0,
    last_delivery_at INTEGER,
    last_delivery_status TEXT CHECK (last_delivery_status IN ('sent','retrying','failed'))
);
INSERT INTO telegram_notification_settings(id) VALUES(1);

CREATE TABLE telegram_alert_state (
    alert_key TEXT PRIMARY KEY CHECK (alert_key IN ('routeros','storage','certificate','account_expiry')),
    active INTEGER NOT NULL CHECK (active IN (0,1)),
    last_queued_active INTEGER NOT NULL CHECK (last_queued_active IN (0,1)),
    last_queued_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE telegram_notification_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    generation INTEGER NOT NULL,
    alert_key TEXT NOT NULL,
    body TEXT NOT NULL CHECK (length(body) <= 1024),
    created_at INTEGER NOT NULL,
    next_attempt_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX telegram_notification_due ON telegram_notification_outbox(next_attempt_at,id);
