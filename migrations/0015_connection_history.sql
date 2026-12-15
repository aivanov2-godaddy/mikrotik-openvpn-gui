-- Observations, not an authoritative RouterOS event log. Account identity, never
-- username, owns the history; deletion removes it instead of transferring it.
CREATE TABLE vpn_connection_observation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL REFERENCES vpn_account(account_id) ON DELETE CASCADE,
    session_key TEXT NOT NULL,
    source_ip TEXT,
    assigned_ip TEXT,
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    estimated_started_at INTEGER,
    router_reported_uptime_seconds INTEGER,
    ended_observed_at INTEGER,
    end_reason TEXT CHECK(end_reason IN ('not_observed','observation_gap','collector_restart','session_changed','router_restarted','account_unbound')),
    upload_bytes INTEGER NOT NULL DEFAULT 0 CHECK(upload_bytes >= 0),
    download_bytes INTEGER NOT NULL DEFAULT 0 CHECK(download_bytes >= 0),
    measured_intervals INTEGER NOT NULL DEFAULT 0,
    excluded_intervals INTEGER NOT NULL DEFAULT 1,
    baseline_interface TEXT,
    baseline_upload TEXT,
    baseline_download TEXT,
    router_uptime INTEGER NOT NULL
);
CREATE UNIQUE INDEX vpn_connection_current_idx ON vpn_connection_observation(account_id,session_key) WHERE ended_observed_at IS NULL;
CREATE INDEX vpn_connection_account_time_idx ON vpn_connection_observation(account_id,id DESC);
CREATE INDEX vpn_connection_retention_idx ON vpn_connection_observation(last_seen_at);
CREATE TABLE vpn_connection_collection (
    id INTEGER PRIMARY KEY CHECK(id=1),
    last_sample_at INTEGER,
    router_uptime INTEGER,
    available INTEGER NOT NULL DEFAULT 0 CHECK(available IN (0,1))
);
INSERT INTO vpn_connection_collection(id) VALUES(1);
