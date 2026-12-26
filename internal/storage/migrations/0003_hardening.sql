-- Agent-hardened profile: token assurance/metadata, persistent budgets,
-- one-time tickets, per-site traffic mode and integrity markers.

ALTER TABLE verification_tokens ADD COLUMN assurance INTEGER NOT NULL DEFAULT 0;
ALTER TABLE verification_tokens ADD COLUMN bind_remoteip TEXT NOT NULL DEFAULT 'off';
ALTER TABLE verification_tokens ADD COLUMN remote_ip_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE verification_tokens ADD COLUMN access TEXT NOT NULL DEFAULT '';
ALTER TABLE verification_tokens ADD COLUMN agent_class TEXT NOT NULL DEFAULT '';
ALTER TABLE verification_tokens ADD COLUMN agent_crawler TEXT NOT NULL DEFAULT '';
ALTER TABLE verification_tokens ADD COLUMN agent_verified INTEGER NOT NULL DEFAULT 0;

CREATE TABLE usage_counters (
    key          TEXT PRIMARY KEY,
    window_start INTEGER NOT NULL,
    count        INTEGER NOT NULL,
    updated_at   INTEGER NOT NULL
);
CREATE INDEX idx_usage_counters_updated ON usage_counters(updated_at);

CREATE TABLE tickets_used (
    id         TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE INDEX idx_tickets_expires ON tickets_used(expires_at);

CREATE TABLE site_traffic (
    site_id    TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
    mode       TEXT NOT NULL DEFAULT 'normal',
    manual     INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

CREATE TABLE integrity_markers (
    id         TEXT PRIMARY KEY,
    site_id    TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    label      TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL DEFAULT 'marker',
    token      TEXT NOT NULL UNIQUE,
    hits       INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER
);
CREATE INDEX idx_integrity_site ON integrity_markers(site_id, created_at);
