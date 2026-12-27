-- Crypto v3 migration marker. Existing assets tables are normalised by
-- sqlite.Store.migrate before this version is recorded (column rename plus
-- startup digest reconciliation); new databases already use the digest column.
CREATE TABLE IF NOT EXISTS edge_tokens (
    id          TEXT PRIMARY KEY,
    site_id     TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    subject     TEXT NOT NULL DEFAULT '',
    action      TEXT NOT NULL DEFAULT '',
    key_id      TEXT NOT NULL DEFAULT '',
    expires_at  INTEGER NOT NULL,
    consumed_at INTEGER,
    created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_edge_tokens_expires ON edge_tokens(expires_at);
