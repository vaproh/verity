-- Internal sites (used for admin sign-in verification challenges) are hidden
-- from admin listings, analytics and normal site routes.
ALTER TABLE sites ADD COLUMN internal INTEGER NOT NULL DEFAULT 0;
CREATE INDEX idx_sites_internal ON sites(internal);
