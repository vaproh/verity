-- Verity initial schema. All timestamps are Unix milliseconds (UTC).

CREATE TABLE sites (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE site_keys (
    id          TEXT PRIMARY KEY,
    site_id     TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    public_key  TEXT NOT NULL UNIQUE,
    secret_hash TEXT NOT NULL UNIQUE,
    created_at  INTEGER NOT NULL,
    revoked_at  INTEGER
);
CREATE INDEX idx_site_keys_site ON site_keys(site_id, revoked_at);

CREATE TABLE site_configs (
    site_id    TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
    config     TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE sessions (
    id              TEXT PRIMARY KEY,
    site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    token_hash      TEXT NOT NULL UNIQUE,
    ua_hash         TEXT NOT NULL DEFAULT '',
    ip_hash         TEXT NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    last_seen_at    INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    verified_count  INTEGER NOT NULL DEFAULT 0,
    challenge_count INTEGER NOT NULL DEFAULT 0,
    failed_count    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_sessions_site_seen ON sessions(site_id, last_seen_at);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE challenges (
    id                TEXT PRIMARY KEY,
    site_id           TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    session_id        TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    provider          TEXT NOT NULL,
    state             TEXT NOT NULL,
    action            TEXT NOT NULL DEFAULT '',
    hostname          TEXT NOT NULL DEFAULT '',
    payload           TEXT NOT NULL DEFAULT '{}',
    public_payload    TEXT NOT NULL DEFAULT '{}',
    attempts          INTEGER NOT NULL DEFAULT 0,
    max_attempts      INTEGER NOT NULL DEFAULT 1,
    difficulty        INTEGER NOT NULL DEFAULT 0,
    risk_score        INTEGER NOT NULL DEFAULT 0,
    risk_band         TEXT NOT NULL DEFAULT '',
    created_at        INTEGER NOT NULL,
    issued_at         INTEGER,
    verified_at       INTEGER,
    verify_started_at INTEGER,
    verify_ms         INTEGER,
    expires_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL
);
CREATE INDEX idx_challenges_session ON challenges(session_id, created_at);
CREATE INDEX idx_challenges_site_created ON challenges(site_id, created_at);
CREATE INDEX idx_challenges_expires ON challenges(expires_at);
CREATE INDEX idx_challenges_state_expires ON challenges(state, expires_at);

CREATE TABLE verification_tokens (
    id              TEXT PRIMARY KEY,
    token_hash      TEXT NOT NULL UNIQUE,
    site_id         TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    challenge_id    TEXT NOT NULL UNIQUE REFERENCES challenges(id) ON DELETE CASCADE,
    session_id      TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    action          TEXT NOT NULL,
    hostname        TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    consumed_at     INTEGER,
    consumed_ip_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_tokens_site_created ON verification_tokens(site_id, created_at);
CREATE INDEX idx_tokens_expires ON verification_tokens(expires_at);

CREATE TABLE assets (
    id          TEXT PRIMARY KEY,
    site_id     TEXT REFERENCES sites(id) ON DELETE CASCADE,
    pack        TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL DEFAULT '',
    label       TEXT NOT NULL DEFAULT '',
    filename    TEXT NOT NULL DEFAULT '',
    mime        TEXT NOT NULL,
    width       INTEGER NOT NULL,
    height      INTEGER NOT NULL,
    size_bytes  INTEGER NOT NULL,
    digest      TEXT NOT NULL,
    storage_key TEXT NOT NULL,
    license     TEXT NOT NULL DEFAULT '',
    provenance  TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_assets_owner_sha ON assets(COALESCE(site_id, ''), digest);
CREATE INDEX idx_assets_site_category ON assets(site_id, category);
CREATE INDEX idx_assets_pack ON assets(pack, category);

CREATE TABLE audit_logs (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL,
    site_id TEXT NOT NULL DEFAULT '',
    actor   TEXT NOT NULL DEFAULT '',
    event   TEXT NOT NULL,
    level   TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL DEFAULT '',
    data    TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX idx_audit_ts ON audit_logs(ts);
CREATE INDEX idx_audit_site_ts ON audit_logs(site_id, ts);
CREATE INDEX idx_audit_event_ts ON audit_logs(event, ts);

CREATE TABLE rate_limits (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         INTEGER NOT NULL,
    scope      TEXT NOT NULL,
    bucket_key TEXT NOT NULL,
    site_id    TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_rate_limits_ts ON rate_limits(ts);
CREATE INDEX idx_rate_limits_bucket ON rate_limits(scope, bucket_key, ts);
CREATE INDEX idx_rate_limits_site_ts ON rate_limits(site_id, ts);

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
