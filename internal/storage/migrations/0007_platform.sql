-- Operator and distribution platform features: scoped admin API keys,
-- webhooks, read-only share links, risk accounts and the form proxy.

CREATE TABLE admin_api_keys (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    scope        TEXT NOT NULL,
    site_id      TEXT REFERENCES sites(id) ON DELETE CASCADE,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER,
    revoked_at   INTEGER
);
CREATE INDEX idx_admin_api_keys_hash ON admin_api_keys(token_hash);

CREATE TABLE webhooks (
    id         TEXT PRIMARY KEY,
    site_id    TEXT REFERENCES sites(id) ON DELETE CASCADE,
    url        TEXT NOT NULL,
    secret     TEXT NOT NULL,
    events     TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_webhooks_site ON webhooks(site_id);

CREATE TABLE share_links (
    id         TEXT PRIMARY KEY,
    site_id    TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    scope      TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX idx_share_links_site ON share_links(site_id);

CREATE TABLE accounts (
    id           TEXT PRIMARY KEY,
    site_id      TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    account_hash TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    flags        TEXT NOT NULL DEFAULT '[]'
);
CREATE UNIQUE INDEX idx_accounts_site_hash ON accounts(site_id, account_hash);

CREATE TABLE form_destinations (
    site_id        TEXT PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
    dest_url       TEXT NOT NULL,
    allowlist      TEXT NOT NULL DEFAULT '[]',
    forward_secret TEXT NOT NULL,
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);
