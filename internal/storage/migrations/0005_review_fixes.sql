-- Review fixes: challenge client binding + assurance, site-scoped client
-- states, arena stats indexes.

ALTER TABLE challenges ADD COLUMN client_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE challenges ADD COLUMN assurance INTEGER NOT NULL DEFAULT 0;

DROP TABLE client_states;
CREATE TABLE client_states (
    site_id     TEXT NOT NULL,
    client_hash TEXT NOT NULL,
    state       TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (site_id, client_hash)
);
CREATE INDEX idx_client_states_updated ON client_states(updated_at);

CREATE INDEX idx_challenges_created ON challenges(created_at);
CREATE INDEX idx_challenges_verified_at ON challenges(verified_at);
CREATE INDEX idx_tokens_consumed_at ON verification_tokens(consumed_at);
