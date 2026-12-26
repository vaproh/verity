-- Client identity state: a signed client_id becomes "new" after its
-- pre-challenge ticket is consumed and "verified" after its first successful
-- challenge verification. Only verified clients follow the normal policy.
CREATE TABLE client_states (
    client_hash TEXT PRIMARY KEY,
    state       TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    updated_at  INTEGER NOT NULL
);
CREATE INDEX idx_client_states_updated ON client_states(updated_at);
