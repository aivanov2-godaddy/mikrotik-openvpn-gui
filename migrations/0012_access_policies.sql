CREATE TABLE access_policy (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL COLLATE NOCASE UNIQUE,
    base_profile TEXT NOT NULL,
    profile_name TEXT NOT NULL UNIQUE,
    routeros_id TEXT,
    upload_mbps INTEGER CHECK(upload_mbps IS NULL OR upload_mbps BETWEEN 1 AND 100000),
    download_mbps INTEGER CHECK(download_mbps IS NULL OR download_mbps BETWEEN 1 AND 100000),
    session_minutes INTEGER CHECK(session_minutes IS NULL OR session_minutes BETWEEN 1 AND 10080),
    settings_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','active','deleting')),
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
