-- Minimal SQLite schema for MANTLE RedTeam foundation
-- This file is idempotent via CREATE TABLE IF NOT EXISTS

CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Store schema version (e.g., 1)
INSERT OR IGNORE INTO metadata (key, value) VALUES ('schema_version', '1');
