-- Dashboard-aligned fields: webhook enable toggle and share-link labels.
ALTER TABLE webhooks ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE share_links ADD COLUMN label TEXT NOT NULL DEFAULT '';
