package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vaproh/verity/internal/domain"
)

// --- admin API keys ---

const apiKeyCols = `id, name, token_hash, scope, site_id, created_at, last_used_at, revoked_at`

func scanAPIKey(sc interface{ Scan(dest ...any) error }) (*domain.AdminAPIKey, error) {
	var k domain.AdminAPIKey
	var siteID sql.NullString
	var created int64
	var lastUsed, revoked sql.NullInt64
	if err := sc.Scan(&k.ID, &k.Name, &k.TokenHash, &k.Scope, &siteID, &created, &lastUsed, &revoked); err != nil {
		return nil, err
	}
	if siteID.Valid {
		v := siteID.String
		k.SiteID = &v
	}
	k.CreatedAt = fromMs(created)
	k.LastUsedAt = nullTimePtr(lastUsed)
	k.RevokedAt = nullTimePtr(revoked)
	return &k, nil
}

// CreateAPIKey inserts a scoped admin API key.
func (s *Store) CreateAPIKey(ctx context.Context, k *domain.AdminAPIKey) error {
	if k == nil || k.ID == "" || k.TokenHash == "" {
		return errors.New("sqlite: api key fields required")
	}
	var siteID any
	if k.SiteID != nil {
		siteID = *k.SiteID
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO admin_api_keys(id, name, token_hash, scope, site_id, created_at, last_used_at, revoked_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.Name, k.TokenHash, k.Scope, siteID, ms(k.CreatedAt), timePtrMs(k.LastUsedAt), timePtrMs(k.RevokedAt))
	if err != nil {
		return fmt.Errorf("sqlite: create api key: %w", mapErr(err))
	}
	return nil
}

// ListAPIKeys returns all API keys, newest first.
func (s *Store) ListAPIKeys(ctx context.Context) ([]domain.AdminAPIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+apiKeyCols+" FROM admin_api_keys ORDER BY created_at DESC, id DESC")
	if err != nil {
		return nil, fmt.Errorf("sqlite: list api keys: %w", err)
	}
	defer rows.Close()
	out := make([]domain.AdminAPIKey, 0)
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: scan api key: %w", err)
		}
		out = append(out, *k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list api keys: %w", err)
	}
	return out, nil
}

// GetAPIKeyByHash resolves an API key by token hash (including revoked keys).
func (s *Store) GetAPIKeyByHash(ctx context.Context, tokenHash string) (*domain.AdminAPIKey, error) {
	k, err := scanAPIKey(s.db.QueryRowContext(ctx,
		"SELECT "+apiKeyCols+" FROM admin_api_keys WHERE token_hash = ?", tokenHash))
	if err != nil {
		return nil, fmt.Errorf("sqlite: get api key: %w", mapErr(err))
	}
	return k, nil
}

// TouchAPIKey records the last use time of a key.
func (s *Store) TouchAPIKey(ctx context.Context, id string, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, "UPDATE admin_api_keys SET last_used_at = ? WHERE id = ?", ms(now), id); err != nil {
		return fmt.Errorf("sqlite: touch api key: %w", err)
	}
	return nil
}

// RevokeAPIKey marks a key revoked. It returns false when the key is missing.
func (s *Store) RevokeAPIKey(ctx context.Context, id string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		"UPDATE admin_api_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ?", ms(now), id)
	if err != nil {
		return false, fmt.Errorf("sqlite: revoke api key: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: revoke api key: %w", err)
	}
	return n > 0, nil
}

// --- webhooks ---

const webhookCols = `id, site_id, url, secret, events, enabled, created_at`

func scanWebhook(sc interface{ Scan(dest ...any) error }) (*domain.Webhook, error) {
	var w domain.Webhook
	var siteID sql.NullString
	var events string
	var enabled int
	var created int64
	if err := sc.Scan(&w.ID, &siteID, &w.URL, &w.Secret, &events, &enabled, &created); err != nil {
		return nil, err
	}
	if siteID.Valid {
		v := siteID.String
		w.SiteID = &v
	}
	w.Events = []string{}
	if events != "" {
		if err := json.Unmarshal([]byte(events), &w.Events); err != nil {
			w.Events = []string{}
		}
	}
	w.Enabled = enabled != 0
	w.CreatedAt = fromMs(created)
	return &w, nil
}

// CreateWebhook inserts a webhook subscription.
func (s *Store) CreateWebhook(ctx context.Context, w *domain.Webhook) error {
	if w == nil || w.ID == "" || w.URL == "" || w.Secret == "" {
		return errors.New("sqlite: webhook fields required")
	}
	events := w.Events
	if events == nil {
		events = []string{}
	}
	raw, err := json.Marshal(events)
	if err != nil {
		return fmt.Errorf("sqlite: marshal webhook events: %w", err)
	}
	var siteID any
	if w.SiteID != nil {
		siteID = *w.SiteID
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO webhooks(id, site_id, url, secret, events, enabled, created_at) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		w.ID, siteID, w.URL, w.Secret, string(raw), 1, ms(w.CreatedAt))
	if err != nil {
		return fmt.Errorf("sqlite: create webhook: %w", mapErr(err))
	}
	return nil
}

// ListWebhooks returns webhooks, optionally filtered to one site.
func (s *Store) ListWebhooks(ctx context.Context, siteID string) ([]domain.Webhook, error) {
	q := "SELECT " + webhookCols + " FROM webhooks"
	var args []any
	if siteID != "" {
		q += " WHERE site_id = ?"
		args = append(args, siteID)
	}
	q += " ORDER BY created_at DESC, id DESC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list webhooks: %w", err)
	}
	defer rows.Close()
	out := make([]domain.Webhook, 0)
	for rows.Next() {
		w, err := scanWebhook(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: scan webhook: %w", err)
		}
		out = append(out, *w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list webhooks: %w", err)
	}
	return out, nil
}

// UpdateWebhook pauses/resumes a webhook or replaces its event list.
func (s *Store) UpdateWebhook(ctx context.Context, id string, enabled *bool, events []string) (*domain.Webhook, error) {
	if enabled != nil {
		if _, err := s.db.ExecContext(ctx, "UPDATE webhooks SET enabled = ? WHERE id = ?", boolInt(*enabled), id); err != nil {
			return nil, fmt.Errorf("sqlite: update webhook enabled: %w", err)
		}
	}
	if events != nil {
		raw, err := json.Marshal(events)
		if err != nil {
			return nil, fmt.Errorf("sqlite: marshal webhook events: %w", err)
		}
		if _, err := s.db.ExecContext(ctx, "UPDATE webhooks SET events = ? WHERE id = ?", string(raw), id); err != nil {
			return nil, fmt.Errorf("sqlite: update webhook events: %w", err)
		}
	}
	w, err := scanWebhook(s.db.QueryRowContext(ctx, "SELECT "+webhookCols+" FROM webhooks WHERE id = ?", id))
	if err != nil {
		return nil, fmt.Errorf("sqlite: get updated webhook: %w", mapErr(err))
	}
	return w, nil
}

// DeleteWebhook removes a webhook by id.
func (s *Store) DeleteWebhook(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM webhooks WHERE id = ?", id)
	if err != nil {
		return false, fmt.Errorf("sqlite: delete webhook: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: delete webhook: %w", err)
	}
	return n > 0, nil
}

// --- share links ---

const shareLinkCols = `id, site_id, token_hash, scope, label, expires_at, created_at`

func scanShareLink(sc interface{ Scan(dest ...any) error }) (*domain.ShareLink, error) {
	var l domain.ShareLink
	var expires, created int64
	if err := sc.Scan(&l.ID, &l.SiteID, &l.TokenHash, &l.Scope, &l.Label, &expires, &created); err != nil {
		return nil, err
	}
	l.ExpiresAt = fromMs(expires)
	l.CreatedAt = fromMs(created)
	return &l, nil
}

// CreateShareLink inserts a read-only share link.
func (s *Store) CreateShareLink(ctx context.Context, l *domain.ShareLink) error {
	if l == nil || l.ID == "" || l.SiteID == "" || l.TokenHash == "" {
		return errors.New("sqlite: share link fields required")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO share_links(id, site_id, token_hash, scope, label, expires_at, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?)`,
		l.ID, l.SiteID, l.TokenHash, l.Scope, l.Label, ms(l.ExpiresAt), ms(l.CreatedAt))
	if err != nil {
		return fmt.Errorf("sqlite: create share link: %w", mapErr(err))
	}
	return nil
}

// ListShareLinks returns share links, newest first, optionally for one site.
func (s *Store) ListShareLinks(ctx context.Context, siteID string) ([]domain.ShareLink, error) {
	q := "SELECT " + shareLinkCols + " FROM share_links"
	var args []any
	if siteID != "" {
		q += " WHERE site_id = ?"
		args = append(args, siteID)
	}
	q += " ORDER BY created_at DESC, id DESC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list share links: %w", err)
	}
	defer rows.Close()
	out := make([]domain.ShareLink, 0)
	for rows.Next() {
		if l, err := scanShareLink(rows); err != nil {
			return nil, fmt.Errorf("sqlite: scan share link: %w", err)
		} else {
			out = append(out, *l)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list share links: %w", err)
	}
	return out, nil
}

// GetShareLinkByHash resolves a share link by token hash (including expired).
func (s *Store) GetShareLinkByHash(ctx context.Context, tokenHash string) (*domain.ShareLink, error) {
	l, err := scanShareLink(s.db.QueryRowContext(ctx,
		"SELECT "+shareLinkCols+" FROM share_links WHERE token_hash = ?", tokenHash))
	if err != nil {
		return nil, fmt.Errorf("sqlite: get share link: %w", mapErr(err))
	}
	return l, nil
}

// DeleteShareLink removes a share link, revoking it.
func (s *Store) DeleteShareLink(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM share_links WHERE id = ?", id)
	if err != nil {
		return false, fmt.Errorf("sqlite: delete share link: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: delete share link: %w", err)
	}
	return n > 0, nil
}

// --- accounts ---

const accountCols = `id, site_id, account_hash, created_at, last_seen_at, flags`

func scanAccount(sc interface{ Scan(dest ...any) error }) (*domain.Account, error) {
	var a domain.Account
	var created, lastSeen int64
	var flags string
	if err := sc.Scan(&a.ID, &a.SiteID, &a.AccountHash, &created, &lastSeen, &flags); err != nil {
		return nil, err
	}
	a.CreatedAt = fromMs(created)
	a.LastSeenAt = fromMs(lastSeen)
	a.Flags = []string{}
	if flags != "" {
		if err := json.Unmarshal([]byte(flags), &a.Flags); err != nil {
			a.Flags = []string{}
		}
	}
	return &a, nil
}

// UpsertAccount inserts or updates the account row keyed by (site_id, account_hash).
func (s *Store) UpsertAccount(ctx context.Context, a *domain.Account) (*domain.Account, error) {
	if a == nil || a.SiteID == "" || a.AccountHash == "" {
		return nil, errors.New("sqlite: account fields required")
	}
	if a.ID == "" {
		return nil, errors.New("sqlite: account id required")
	}
	flags := a.Flags
	if flags == nil {
		flags = []string{}
	}
	raw, err := json.Marshal(flags)
	if err != nil {
		return nil, fmt.Errorf("sqlite: marshal account flags: %w", err)
	}
	now := a.LastSeenAt
	if now.IsZero() {
		now = a.CreatedAt
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO accounts(id, site_id, account_hash, created_at, last_seen_at, flags)
		 VALUES(?, ?, ?, ?, ?, ?)
		 ON CONFLICT(site_id, account_hash) DO UPDATE SET
		   last_seen_at = excluded.last_seen_at,
		   flags = excluded.flags`,
		a.ID, a.SiteID, a.AccountHash, ms(a.CreatedAt), ms(now), string(raw))
	if err != nil {
		return nil, fmt.Errorf("sqlite: upsert account: %w", mapErr(err))
	}
	out, err := scanAccount(s.db.QueryRowContext(ctx,
		"SELECT "+accountCols+" FROM accounts WHERE site_id = ? AND account_hash = ?", a.SiteID, a.AccountHash))
	if err != nil {
		return nil, fmt.Errorf("sqlite: reload account: %w", mapErr(err))
	}
	return out, nil
}

// ListAccounts returns account records, newest seen first. Empty siteID lists
// all external sites.
func (s *Store) ListAccounts(ctx context.Context, siteID string) ([]domain.Account, error) {
	q := "SELECT " + accountCols + " FROM accounts"
	var args []any
	if siteID != "" {
		q += " WHERE site_id = ?"
		args = append(args, siteID)
	} else {
		q += " WHERE site_id NOT IN (SELECT id FROM sites WHERE internal = 1)"
	}
	q += " ORDER BY last_seen_at DESC, id DESC"
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list accounts: %w", err)
	}
	defer rows.Close()
	out := make([]domain.Account, 0)
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: scan account: %w", err)
		}
		out = append(out, *a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list accounts: %w", err)
	}
	return out, nil
}

// --- form proxy destinations ---

const formDestCols = `site_id, dest_url, allowlist, forward_secret, created_at, updated_at`

func scanFormDestination(sc interface{ Scan(dest ...any) error }) (*domain.FormDestination, error) {
	var d domain.FormDestination
	var allowlist string
	var created, updated int64
	if err := sc.Scan(&d.SiteID, &d.DestURL, &allowlist, &d.ForwardSecret, &created, &updated); err != nil {
		return nil, err
	}
	d.Allowlist = []string{}
	if allowlist != "" {
		if err := json.Unmarshal([]byte(allowlist), &d.Allowlist); err != nil {
			d.Allowlist = []string{}
		}
	}
	d.CreatedAt = fromMs(created)
	d.UpdatedAt = fromMs(updated)
	return &d, nil
}

// GetFormDestination returns the destination configured for a site.
func (s *Store) GetFormDestination(ctx context.Context, siteID string) (*domain.FormDestination, error) {
	d, err := scanFormDestination(s.db.QueryRowContext(ctx,
		"SELECT "+formDestCols+" FROM form_destinations WHERE site_id = ?", siteID))
	if err != nil {
		return nil, fmt.Errorf("sqlite: get form destination: %w", mapErr(err))
	}
	return d, nil
}

// SetFormDestination inserts or updates a site's form destination.
func (s *Store) SetFormDestination(ctx context.Context, d *domain.FormDestination) error {
	if d == nil || d.SiteID == "" || d.DestURL == "" || d.ForwardSecret == "" {
		return errors.New("sqlite: form destination fields required")
	}
	allow := d.Allowlist
	if allow == nil {
		allow = []string{}
	}
	raw, err := json.Marshal(allow)
	if err != nil {
		return fmt.Errorf("sqlite: marshal form allowlist: %w", err)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO form_destinations(site_id, dest_url, allowlist, forward_secret, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?)
		 ON CONFLICT(site_id) DO UPDATE SET
		   dest_url = excluded.dest_url,
		   allowlist = excluded.allowlist,
		   forward_secret = excluded.forward_secret,
		   updated_at = excluded.updated_at`,
		d.SiteID, d.DestURL, string(raw), d.ForwardSecret, ms(d.CreatedAt), ms(d.UpdatedAt))
	if err != nil {
		return fmt.Errorf("sqlite: set form destination: %w", mapErr(err))
	}
	return nil
}

// DeleteFormDestination removes a site's form destination.
func (s *Store) DeleteFormDestination(ctx context.Context, siteID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM form_destinations WHERE site_id = ?", siteID)
	if err != nil {
		return false, fmt.Errorf("sqlite: delete form destination: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: delete form destination: %w", err)
	}
	return n > 0, nil
}
