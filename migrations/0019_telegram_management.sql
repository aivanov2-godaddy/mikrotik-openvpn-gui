-- Shared, bot-bound at-most-once cursor. No commands, credentials or message
-- bodies are persisted; confirmations live only in bounded process memory.
CREATE TABLE telegram_update_cursor (
 id INTEGER PRIMARY KEY CHECK(id=1),
 next_offset INTEGER NOT NULL DEFAULT 0 CHECK(next_offset>=0),
 initialized INTEGER NOT NULL DEFAULT 0 CHECK(initialized IN(0,1)),
 bot_id INTEGER NOT NULL DEFAULT 0 CHECK(bot_id>=0),
 last_update_at INTEGER NOT NULL DEFAULT 0 CHECK(last_update_at>=0)
);
INSERT INTO telegram_update_cursor(id) VALUES(1);
