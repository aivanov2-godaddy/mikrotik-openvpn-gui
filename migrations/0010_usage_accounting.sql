CREATE TABLE vpn_usage_baseline (
    account_id TEXT PRIMARY KEY,
    identity TEXT NOT NULL,
    upload_bytes TEXT NOT NULL,
    download_bytes TEXT NOT NULL,
    router_uptime INTEGER NOT NULL,
    session_uptime INTEGER NOT NULL,
    sampled_at INTEGER NOT NULL
);
CREATE TABLE vpn_usage_daily (
    account_id TEXT NOT NULL,
    username TEXT NOT NULL,
    day TEXT NOT NULL,
    upload_bytes INTEGER NOT NULL CHECK(upload_bytes >= 0),
    download_bytes INTEGER NOT NULL CHECK(download_bytes >= 0),
    PRIMARY KEY (account_id, day)
);
CREATE TABLE vpn_usage_collection (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    last_sample_at INTEGER
);
INSERT INTO vpn_usage_collection (id) VALUES (1);
