-- Initial schema metadata table for OPEN (M1 Foundation).
-- Tracks schema metadata independently of SQLx's internal _sqlx_migrations table.
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO schema_meta (key, value, updated_at)
VALUES
    ('app_name', 'OPEN', strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
    ('schema_version', '1', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));
