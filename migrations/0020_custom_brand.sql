CREATE TABLE custom_brand (
 id INTEGER PRIMARY KEY CHECK(id=1), revision TEXT NOT NULL, source_url TEXT NOT NULL,
 site_name TEXT NOT NULL, primary_color TEXT NOT NULL, background_color TEXT NOT NULL,
 text_color TEXT NOT NULL, font_family TEXT NOT NULL, logo BLOB, logo_mime TEXT, font BLOB
);
CREATE TABLE custom_brand_drafts (
 id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL, source_url TEXT NOT NULL,
 site_name TEXT NOT NULL, primary_color TEXT NOT NULL, background_color TEXT NOT NULL,
 text_color TEXT NOT NULL, font_family TEXT NOT NULL, logo BLOB, logo_mime TEXT, font BLOB
);
