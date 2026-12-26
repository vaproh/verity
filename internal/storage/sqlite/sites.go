package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

// CreateSite inserts the site, its config and its first key in one transaction.
func (s *Store) CreateSite(ctx context.Context, site *domain.Site, cfg *domain.SiteConfig, key *domain.SiteKey) error {
	if site == nil || key == nil {
		return errors.New("sqlite: create site: nil site or key")
	}
	if cfg == nil {
		d := domain.DefaultSiteConfig()
		cfg = &d
	}
	cfgJSON, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("sqlite: marshal site config: %w", err)
	}
	if key.SiteID == "" {
		key.SiteID = site.ID
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin create site: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		"INSERT INTO sites(id, name, internal, created_at, updated_at) VALUES(?, ?, ?, ?, ?)",
		site.ID, site.Name, boolInt(site.Internal), ms(site.CreatedAt), ms(site.UpdatedAt)); err != nil {
		return fmt.Errorf("sqlite: insert site: %w", mapErr(err))
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO site_configs(site_id, config, updated_at) VALUES(?, ?, ?)",
		site.ID, string(cfgJSON), ms(site.UpdatedAt)); err != nil {
		return fmt.Errorf("sqlite: insert site config: %w", mapErr(err))
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO site_keys(id, site_id, public_key, secret_hash, created_at, revoked_at) VALUES(?, ?, ?, ?, ?, ?)",
		key.ID, site.ID, key.PublicKey, key.SecretHash, ms(key.CreatedAt), timePtrMs(key.RevokedAt)); err != nil {
		return fmt.Errorf("sqlite: insert site key: %w", mapErr(err))
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit create site: %w", wrapConflict(err))
	}
	return nil
}

func scanSite(sc interface{ Scan(dest ...any) error }) (*domain.Site, error) {
	var site domain.Site
	var created, updated int64
	var internal int
	if err := sc.Scan(&site.ID, &site.Name, &internal, &created, &updated); err != nil {
		return nil, err
	}
	site.Internal = internal != 0
	site.CreatedAt = fromMs(created)
	site.UpdatedAt = fromMs(updated)
	return &site, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// GetSite returns the site or storage.ErrNotFound.
func (s *Store) GetSite(ctx context.Context, id string) (*domain.Site, error) {
	site, err := scanSite(s.db.QueryRowContext(ctx,
		"SELECT id, name, internal, created_at, updated_at FROM sites WHERE id = ?", id))
	if err != nil {
		return nil, fmt.Errorf("sqlite: get site %q: %w", id, mapErr(err))
	}
	return site, nil
}

// GetSiteWithConfig returns the site and its decoded config.
func (s *Store) GetSiteWithConfig(ctx context.Context, id string) (*domain.Site, *domain.SiteConfig, error) {
	var site domain.Site
	var created, updated int64
	var internal int
	var cfgJSON string
	err := s.db.QueryRowContext(ctx,
		"SELECT s.id, s.name, s.internal, s.created_at, s.updated_at, c.config FROM sites s JOIN site_configs c ON c.site_id = s.id WHERE s.id = ?",
		id).Scan(&site.ID, &site.Name, &internal, &created, &updated, &cfgJSON)
	if err != nil {
		return nil, nil, fmt.Errorf("sqlite: get site %q: %w", id, mapErr(err))
	}
	site.Internal = internal != 0
	site.CreatedAt = fromMs(created)
	site.UpdatedAt = fromMs(updated)
	// Decode over defaults so configs stored by older versions pick up newly
	// added fields (for example widget.verification_mode or image.packs).
	cfg := domain.DefaultSiteConfig()
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		return nil, nil, fmt.Errorf("sqlite: decode config for site %q: %w", id, err)
	}
	return &site, &cfg, nil
}

// ListSites returns all sites ordered by created_at, name.
func (s *Store) ListSites(ctx context.Context) ([]domain.Site, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id, name, internal, created_at, updated_at FROM sites WHERE internal = 0 ORDER BY created_at, name")
	if err != nil {
		return nil, fmt.Errorf("sqlite: list sites: %w", err)
	}
	defer rows.Close()
	out := make([]domain.Site, 0)
	for rows.Next() {
		site, err := scanSite(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: scan site: %w", err)
		}
		out = append(out, *site)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list sites: %w", err)
	}
	return out, nil
}

// UpdateSite updates the name (if non-nil) and/or replaces the config (if non-nil).
func (s *Store) UpdateSite(ctx context.Context, id string, name *string, cfg *domain.SiteConfig, now time.Time) (*domain.Site, error) {
	var cfgJSON string
	if cfg != nil {
		b, err := json.Marshal(cfg)
		if err != nil {
			return nil, fmt.Errorf("sqlite: marshal site config: %w", err)
		}
		cfgJSON = string(b)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("sqlite: begin update site: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var nameArg any
	if name != nil {
		nameArg = *name
	}
	res, err := tx.ExecContext(ctx,
		"UPDATE sites SET name = COALESCE(?, name), updated_at = ? WHERE id = ? AND internal = 0",
		nameArg, ms(now), id)
	if err != nil {
		return nil, fmt.Errorf("sqlite: update site: %w", mapErr(err))
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, fmt.Errorf("sqlite: update site: %w", err)
	} else if n == 0 {
		return nil, fmt.Errorf("sqlite: update site %q: %w", id, storage.ErrNotFound)
	}
	if cfg != nil {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO site_configs(site_id, config, updated_at) VALUES(?, ?, ?)
			 ON CONFLICT(site_id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at`,
			id, cfgJSON, ms(now)); err != nil {
			return nil, fmt.Errorf("sqlite: update site config: %w", mapErr(err))
		}
	}
	site, err := scanSite(tx.QueryRowContext(ctx,
		"SELECT id, name, internal, created_at, updated_at FROM sites WHERE id = ?", id))
	if err != nil {
		return nil, fmt.Errorf("sqlite: reload site: %w", mapErr(err))
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("sqlite: commit update site: %w", wrapConflict(err))
	}
	return site, nil
}

// UpdateSiteConfig replaces the stored config of any site, including hidden
// internal sites, without touching the name or visibility flags.
func (s *Store) UpdateSiteConfig(ctx context.Context, id string, cfg *domain.SiteConfig, now time.Time) error {
	if cfg == nil {
		return errors.New("sqlite: nil site config")
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("sqlite: marshal site config: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin update site config: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, "UPDATE sites SET updated_at = ? WHERE id = ?", ms(now), id)
	if err != nil {
		return fmt.Errorf("sqlite: update site config: %w", mapErr(err))
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("sqlite: update site config: %w", err)
	} else if n == 0 {
		return fmt.Errorf("sqlite: update site config %q: %w", id, storage.ErrNotFound)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO site_configs(site_id, config, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(site_id) DO UPDATE SET config = excluded.config, updated_at = excluded.updated_at`,
		id, string(b), ms(now)); err != nil {
		return fmt.Errorf("sqlite: update site config: %w", mapErr(err))
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit update site config: %w", wrapConflict(err))
	}
	return nil
}

// DeleteSite removes a site; dependent rows cascade via foreign keys.
func (s *Store) DeleteSite(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM sites WHERE id = ? AND internal = 0", id)
	if err != nil {
		return fmt.Errorf("sqlite: delete site %q: %w", id, mapErr(err))
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: delete site %q: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("sqlite: delete site %q: %w", id, storage.ErrNotFound)
	}
	return nil
}

// ListKeys returns all keys of a site (including revoked), newest first.
func (s *Store) ListKeys(ctx context.Context, siteID string) ([]domain.SiteKey, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT id, site_id, public_key, secret_hash, created_at, revoked_at FROM site_keys WHERE site_id = ? ORDER BY created_at DESC, id DESC",
		siteID)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list keys: %w", err)
	}
	defer rows.Close()
	out := make([]domain.SiteKey, 0)
	for rows.Next() {
		var k domain.SiteKey
		var created int64
		var revoked sql.NullInt64
		if err := rows.Scan(&k.ID, &k.SiteID, &k.PublicKey, &k.SecretHash, &created, &revoked); err != nil {
			return nil, fmt.Errorf("sqlite: scan site key: %w", err)
		}
		k.CreatedAt = fromMs(created)
		k.RevokedAt = nullTimePtr(revoked)
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list keys: %w", err)
	}
	return out, nil
}

// RotateKeys revokes all active keys of the site and inserts key atomically.
func (s *Store) RotateKeys(ctx context.Context, siteID string, key *domain.SiteKey, now time.Time) (int, error) {
	if key == nil {
		return 0, errors.New("sqlite: rotate keys: nil key")
	}
	if key.SiteID == "" {
		key.SiteID = siteID
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("sqlite: begin rotate keys: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		"UPDATE site_keys SET revoked_at = ? WHERE site_id = ? AND revoked_at IS NULL",
		ms(now), siteID)
	if err != nil {
		return 0, fmt.Errorf("sqlite: revoke keys: %w", err)
	}
	revoked64, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sqlite: revoke keys: %w", err)
	}
	res, err = tx.ExecContext(ctx, "UPDATE sites SET updated_at = ? WHERE id = ? AND internal = 0", ms(now), siteID)
	if err != nil {
		return 0, fmt.Errorf("sqlite: touch site: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, fmt.Errorf("sqlite: touch site: %w", err)
	} else if n == 0 {
		return 0, fmt.Errorf("sqlite: rotate keys for site %q: %w", siteID, storage.ErrNotFound)
	}
	if _, err := tx.ExecContext(ctx,
		"INSERT INTO site_keys(id, site_id, public_key, secret_hash, created_at, revoked_at) VALUES(?, ?, ?, ?, ?, ?)",
		key.ID, siteID, key.PublicKey, key.SecretHash, ms(key.CreatedAt), timePtrMs(key.RevokedAt)); err != nil {
		return 0, fmt.Errorf("sqlite: insert rotated key: %w", mapErr(err))
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("sqlite: commit rotate keys: %w", wrapConflict(err))
	}
	return int(revoked64), nil
}

// FindSiteByPublicKey resolves an active public key.
func (s *Store) FindSiteByPublicKey(ctx context.Context, publicKey string) (*domain.Site, *domain.SiteConfig, error) {
	var site domain.Site
	var created, updated int64
	var internal int
	var cfgJSON string
	err := s.db.QueryRowContext(ctx,
		`SELECT s.id, s.name, s.internal, s.created_at, s.updated_at, c.config
		 FROM site_keys k
		 JOIN sites s ON s.id = k.site_id
		 JOIN site_configs c ON c.site_id = s.id
		 WHERE k.public_key = ? AND k.revoked_at IS NULL`, publicKey).Scan(
		&site.ID, &site.Name, &internal, &created, &updated, &cfgJSON)
	if err != nil {
		return nil, nil, fmt.Errorf("sqlite: find site by public key: %w", mapErr(err))
	}
	site.Internal = internal != 0
	site.CreatedAt = fromMs(created)
	site.UpdatedAt = fromMs(updated)
	cfg := domain.DefaultSiteConfig()
	if err := json.Unmarshal([]byte(cfgJSON), &cfg); err != nil {
		return nil, nil, fmt.Errorf("sqlite: decode config for site %q: %w", site.ID, err)
	}
	return &site, &cfg, nil
}

// FindSiteBySecretHash resolves an active secret key hash.
func (s *Store) FindSiteBySecretHash(ctx context.Context, secretHash string) (*domain.Site, error) {
	site, err := scanSite(s.db.QueryRowContext(ctx,
		`SELECT s.id, s.name, s.internal, s.created_at, s.updated_at
		 FROM site_keys k
		 JOIN sites s ON s.id = k.site_id
		 WHERE k.secret_hash = ? AND k.revoked_at IS NULL`, secretHash))
	if err != nil {
		return nil, fmt.Errorf("sqlite: find site by secret hash: %w", mapErr(err))
	}
	return site, nil
}

// wrapConflict maps a unique-constraint failure on commit to storage.ErrConflict.
func wrapConflict(err error) error {
	if err == nil {
		return nil
	}
	return mapErr(err)
}
