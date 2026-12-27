package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

const assetCols = `id, site_id, pack, category, label, mime, width, height, size_bytes, digest,
	storage_key, license, provenance, created_at`

func scanAsset(sc interface{ Scan(dest ...any) error }) (*domain.Asset, error) {
	var a domain.Asset
	var siteID sql.NullString
	var created int64
	if err := sc.Scan(&a.ID, &siteID, &a.Pack, &a.Category, &a.Label, &a.MIME, &a.Width, &a.Height,
		&a.SizeBytes, &a.Digest, &a.StorageKey, &a.License, &a.Provenance, &created); err != nil {
		return nil, err
	}
	if siteID.Valid {
		v := siteID.String
		a.SiteID = &v
		a.Builtin = false
	} else {
		a.SiteID = nil
		a.Builtin = true
	}
	a.CreatedAt = fromMs(created)
	return &a, nil
}

// SeedBuiltinAssets inserts built-in assets not yet present and returns the insert count.
func (s *Store) SeedBuiltinAssets(ctx context.Context, assets []domain.Asset) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("sqlite: begin seed assets: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	total := 0
	for i := range assets {
		a := &assets[i]
		res, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO assets(id, site_id, pack, category, label, filename, mime, width, height,
				size_bytes, digest, storage_key, license, provenance, created_at)
			 VALUES(?, NULL, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			a.ID, a.Pack, a.Category, a.Label, a.MIME, a.Width, a.Height, a.SizeBytes, a.Digest,
			a.StorageKey, a.License, a.Provenance, ms(a.CreatedAt))
		if err != nil {
			return 0, fmt.Errorf("sqlite: seed asset %q: %w", a.ID, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return 0, fmt.Errorf("sqlite: seed asset %q: %w", a.ID, err)
		}
		total += int(n)
		if n == 0 {
			if _, err := tx.ExecContext(ctx, `UPDATE assets SET digest = ?, size_bytes = ?, mime = ?, width = ?, height = ? WHERE id = ? AND site_id IS NULL AND digest <> ?`,
				a.Digest, a.SizeBytes, a.MIME, a.Width, a.Height, a.ID, a.Digest); err != nil {
				return 0, fmt.Errorf("sqlite: reconcile asset %q: %w", a.ID, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("sqlite: commit seed assets: %w", err)
	}
	return total, nil
}

// CreateAsset inserts an asset row; duplicate (owner, sha) returns storage.ErrConflict.
func (s *Store) CreateAsset(ctx context.Context, a *domain.Asset) error {
	var siteArg any
	if a.SiteID != nil {
		siteArg = *a.SiteID
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO assets(id, site_id, pack, category, label, filename, mime, width, height,
			size_bytes, digest, storage_key, license, provenance, created_at)
		 VALUES(?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, siteArg, a.Pack, a.Category, a.Label, a.MIME, a.Width, a.Height, a.SizeBytes,
		a.Digest, a.StorageKey, a.License, a.Provenance, ms(a.CreatedAt))
	if err != nil {
		return fmt.Errorf("sqlite: create asset: %w", mapErr(err))
	}
	return nil
}

// GetAsset returns the asset or storage.ErrNotFound.
func (s *Store) GetAsset(ctx context.Context, id string) (*domain.Asset, error) {
	a, err := scanAsset(s.db.QueryRowContext(ctx,
		"SELECT "+assetCols+" FROM assets WHERE id = ?", id))
	if err != nil {
		return nil, fmt.Errorf("sqlite: get asset %q: %w", id, mapErr(err))
	}
	return a, nil
}

// DeleteAsset deletes an asset owned by siteID. Built-ins and other owners never match.
func (s *Store) DeleteAsset(ctx context.Context, id, siteID string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM assets WHERE id = ? AND site_id = ?", id, siteID)
	if err != nil {
		return fmt.Errorf("sqlite: delete asset: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: delete asset: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("sqlite: delete asset %q: %w", id, storage.ErrNotFound)
	}
	return nil
}

// ListAssets lists assets with scope/category/query filters, returning the total and page.
func (s *Store) ListAssets(ctx context.Context, f storage.AssetFilter) ([]domain.Asset, int, error) {
	var conds []string
	var args []any
	add := func(cond string, a ...any) {
		conds = append(conds, cond)
		args = append(args, a...)
	}

	switch f.Scope {
	case "builtin":
		add("site_id IS NULL")
	case "site":
		if f.SiteID == "" {
			return []domain.Asset{}, 0, nil
		}
		add("site_id = ?", f.SiteID)
	default:
		if f.SiteID != "" {
			add("(site_id IS NULL OR site_id = ?)", f.SiteID)
		} else {
			add("(site_id IS NULL OR site_id IN (SELECT id FROM sites WHERE internal = 0))")
		}
	}
	if f.Category != "" {
		add("category = ?", f.Category)
	}
	if f.Query != "" {
		add("(instr(lower(label), lower(?)) > 0 OR instr(lower(pack), lower(?)) > 0 OR instr(lower(category), lower(?)) > 0)",
			f.Query, f.Query, f.Query)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM assets"+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("sqlite: count assets: %w", err)
	}

	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	pageArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+assetCols+" FROM assets"+where+
			` ORDER BY CASE WHEN site_id IS NULL THEN 1 ELSE 0 END,
			  CASE WHEN site_id IS NULL THEN pack ELSE '' END,
			  CASE WHEN site_id IS NULL THEN category ELSE '' END,
			  CASE WHEN site_id IS NULL THEN label ELSE '' END,
			  CASE WHEN site_id IS NOT NULL THEN created_at ELSE 0 END DESC,
			  label, id
			  LIMIT ? OFFSET ?`, pageArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("sqlite: list assets: %w", err)
	}
	defer rows.Close()
	out := make([]domain.Asset, 0)
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("sqlite: scan asset: %w", err)
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("sqlite: list assets: %w", err)
	}
	return out, total, nil
}

// CountSiteAssets counts assets uploaded by a site.
func (s *Store) CountSiteAssets(ctx context.Context, siteID string) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM assets WHERE site_id = ?", siteID).Scan(&n); err != nil {
		return 0, fmt.Errorf("sqlite: count site assets: %w", err)
	}
	return n, nil
}

func appendIn(b *strings.Builder, args *[]any, col string, vals []string) {
	if len(vals) == 0 {
		return
	}
	b.WriteString(" AND " + col + " IN (")
	for i, v := range vals {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("?")
		*args = append(*args, v)
	}
	b.WriteString(")")
}

// PickAssets returns random assets available to the site, preferring site uploads.
func (s *Store) PickAssets(ctx context.Context, siteID string, categories, packs []string, limit int) ([]domain.Asset, error) {
	if limit <= 0 {
		return nil, nil
	}
	var b strings.Builder
	b.WriteString("SELECT " + assetCols + " FROM assets WHERE (site_id IS NULL OR site_id = ?)")
	args := []any{siteID}
	appendIn(&b, &args, "category", categories)
	appendIn(&b, &args, "pack", packs)
	b.WriteString(" ORDER BY CASE WHEN site_id IS NOT NULL THEN 0 ELSE 1 END, RANDOM() LIMIT ?")
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: pick assets: %w", err)
	}
	defer rows.Close()
	out := make([]domain.Asset, 0, limit)
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: scan asset: %w", err)
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: pick assets: %w", err)
	}
	return out, nil
}

// AssetCategories returns distinct non-empty categories available to the site,
// optionally restricted to specific packs.
func (s *Store) AssetCategories(ctx context.Context, siteID string, packs []string) ([]string, error) {
	var b strings.Builder
	b.WriteString("SELECT DISTINCT category FROM assets WHERE (site_id IS NULL OR site_id = ?) AND category != ''")
	args := []any{siteID}
	appendIn(&b, &args, "pack", packs)
	b.WriteString(" ORDER BY category")
	rows, err := s.db.QueryContext(ctx, b.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: asset categories: %w", err)
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, fmt.Errorf("sqlite: scan asset category: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: asset categories: %w", err)
	}
	return out, nil
}

// AssetPacks returns distinct non-empty packs available to the site, sorted.
func (s *Store) AssetPacks(ctx context.Context, siteID string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT DISTINCT pack FROM assets
		 WHERE (site_id IS NULL OR site_id = ?) AND pack != ''
		 ORDER BY pack`, siteID)
	if err != nil {
		return nil, fmt.Errorf("sqlite: asset packs: %w", err)
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("sqlite: scan asset pack: %w", err)
		}
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: asset packs: %w", err)
	}
	return out, nil
}

// SetAssetDigest updates the SHA3-512 content digest of an uploaded asset.
func (s *Store) SetAssetDigest(ctx context.Context, id, digest string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE assets SET digest = ? WHERE id = ? AND site_id IS NOT NULL`, digest, id)
	if err != nil {
		return fmt.Errorf("sqlite: set asset digest: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("sqlite: set asset digest %q: %w", id, storage.ErrNotFound)
	}
	return nil
}
