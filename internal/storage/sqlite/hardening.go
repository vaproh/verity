package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

// UseTicket atomically consumes a one-time ticket id.
func (s *Store) UseTicket(ctx context.Context, id string, expiresAt, now time.Time) (bool, error) {
	if id == "" {
		return false, nil
	}
	// Opportunistically prune expired rows to keep the table small.
	_, _ = s.db.ExecContext(ctx, "DELETE FROM tickets_used WHERE expires_at <= ?", ms(now))
	res, err := s.db.ExecContext(ctx,
		"INSERT OR IGNORE INTO tickets_used(id, expires_at) VALUES(?, ?)", id, ms(expiresAt))
	if err != nil {
		return false, fmt.Errorf("sqlite: use ticket: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: use ticket rows: %w", err)
	}
	return n == 1, nil
}

// IncrementUsage atomically increments a windowed usage counter.
func (s *Store) IncrementUsage(ctx context.Context, key string, windowStart, now time.Time) (int, error) {
	if key == "" {
		return 0, errors.New("sqlite: usage key required")
	}
	var count int
	err := s.db.QueryRowContext(ctx,
		`INSERT INTO usage_counters(key, window_start, count, updated_at)
		 VALUES(?, ?, 1, ?)
		 ON CONFLICT(key) DO UPDATE SET
		   count = CASE WHEN usage_counters.window_start = excluded.window_start THEN usage_counters.count + 1 ELSE 1 END,
		   window_start = excluded.window_start,
		   updated_at = excluded.updated_at
		 RETURNING count`,
		key, ms(windowStart), ms(now)).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("sqlite: increment usage: %w", err)
	}
	return count, nil
}

// GetSiteTraffic returns the current traffic mode and whether it is manually pinned.
func (s *Store) GetSiteTraffic(ctx context.Context, siteID string) (string, bool, error) {
	var mode string
	var manual int
	err := s.db.QueryRowContext(ctx, "SELECT mode, manual FROM site_traffic WHERE site_id = ?", siteID).Scan(&mode, &manual)
	if errors.Is(err, sql.ErrNoRows) {
		return "normal", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("sqlite: get site traffic: %w", err)
	}
	return mode, manual != 0, nil
}

// SetSiteTraffic upserts the traffic mode for a site.
func (s *Store) SetSiteTraffic(ctx context.Context, siteID, mode string, manual bool, now time.Time) error {
	manualInt := 0
	if manual {
		manualInt = 1
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO site_traffic(site_id, mode, manual, updated_at) VALUES(?, ?, ?, ?)
		 ON CONFLICT(site_id) DO UPDATE SET mode = excluded.mode, manual = excluded.manual, updated_at = excluded.updated_at`,
		siteID, mode, manualInt, ms(now))
	if err != nil {
		return fmt.Errorf("sqlite: set site traffic: %w", err)
	}
	return nil
}

const integrityCols = `id, site_id, label, kind, token, hits, created_at, expires_at`

func scanIntegrity(sc interface{ Scan(dest ...any) error }) (*domain.IntegrityMarker, error) {
	var m domain.IntegrityMarker
	var created int64
	var expires sql.NullInt64
	if err := sc.Scan(&m.ID, &m.SiteID, &m.Label, &m.Kind, &m.Token, &m.Hits, &created, &expires); err != nil {
		return nil, err
	}
	m.CreatedAt = fromMs(created)
	m.ExpiresAt = nullTimePtr(expires)
	return &m, nil
}

// CreateIntegrityMarker inserts a marker.
func (s *Store) CreateIntegrityMarker(ctx context.Context, m *domain.IntegrityMarker) error {
	if m == nil || m.ID == "" || m.SiteID == "" || m.Token == "" {
		return errors.New("sqlite: integrity marker fields required")
	}
	var expires any
	if m.ExpiresAt != nil {
		expires = ms(*m.ExpiresAt)
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO integrity_markers(id, site_id, label, kind, token, hits, created_at, expires_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		m.ID, m.SiteID, m.Label, m.Kind, m.Token, m.Hits, ms(m.CreatedAt), expires)
	if err != nil {
		return fmt.Errorf("sqlite: create integrity marker: %w", mapErr(err))
	}
	return nil
}

// ListIntegrityMarkers lists markers for a site (newest first).
func (s *Store) ListIntegrityMarkers(ctx context.Context, siteID string) ([]domain.IntegrityMarker, error) {
	rows, err := s.db.QueryContext(ctx,
		"SELECT "+integrityCols+" FROM integrity_markers WHERE site_id = ? ORDER BY created_at DESC", siteID)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list integrity markers: %w", err)
	}
	defer rows.Close()
	out := make([]domain.IntegrityMarker, 0)
	for rows.Next() {
		m, err := scanIntegrity(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: scan integrity marker: %w", err)
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: integrity markers: %w", err)
	}
	return out, nil
}

// DeleteIntegrityMarker deletes a marker owned by siteID.
func (s *Store) DeleteIntegrityMarker(ctx context.Context, siteID, id string) error {
	res, err := s.db.ExecContext(ctx, "DELETE FROM integrity_markers WHERE id = ? AND site_id = ?", id, siteID)
	if err != nil {
		return fmt.Errorf("sqlite: delete integrity marker: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("sqlite: integrity marker %q: %w", id, storage.ErrNotFound)
	}
	return nil
}

// GetIntegrityByToken returns the marker for a public token.
func (s *Store) GetIntegrityByToken(ctx context.Context, token string) (*domain.IntegrityMarker, error) {
	m, err := scanIntegrity(s.db.QueryRowContext(ctx,
		"SELECT "+integrityCols+" FROM integrity_markers WHERE token = ?", token))
	if err != nil {
		return nil, fmt.Errorf("sqlite: get integrity marker: %w", mapErr(err))
	}
	return m, nil
}

// RecordIntegrityHit increments a marker's hit count and returns the new count.
func (s *Store) RecordIntegrityHit(ctx context.Context, id string, now time.Time) (int, error) {
	var hits int
	err := s.db.QueryRowContext(ctx,
		`UPDATE integrity_markers SET hits = hits + 1 WHERE id = ? RETURNING hits`, id).Scan(&hits)
	if err != nil {
		return 0, fmt.Errorf("sqlite: record integrity hit: %w", mapErr(err))
	}
	_ = now
	return hits, nil
}

// ClientState returns "", "new" or "verified" for a site-scoped client hash.
func (s *Store) ClientState(ctx context.Context, siteID, clientHash string) (string, error) {
	if clientHash == "" || siteID == "" {
		return "", nil
	}
	var state string
	err := s.db.QueryRowContext(ctx, "SELECT state FROM client_states WHERE site_id = ? AND client_hash = ?", siteID, clientHash).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("sqlite: client state: %w", err)
	}
	return state, nil
}

// SetClientState upserts a site-scoped client identity state. A verified
// client is never downgraded back to new.
func (s *Store) SetClientState(ctx context.Context, siteID, clientHash, state string, now time.Time) error {
	if clientHash == "" || siteID == "" {
		return errors.New("sqlite: client site and hash required")
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO client_states(site_id, client_hash, state, created_at, updated_at) VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(site_id, client_hash) DO UPDATE SET
		   state = CASE WHEN client_states.state = 'verified' THEN 'verified' ELSE excluded.state END,
		   updated_at = excluded.updated_at`,
		siteID, clientHash, state, ms(now), ms(now))
	if err != nil {
		return fmt.Errorf("sqlite: set client state: %w", err)
	}
	return nil
}

// AgentOutcomeCounts aggregates agent policy audit outcomes for a site.
func (s *Store) AgentOutcomeCounts(ctx context.Context, siteID string, since time.Time) (map[string]int, error) {
	out := map[string]int{"blocked": 0, "limited": 0, "challenged": 0, "allowed": 0}
	row := s.db.QueryRowContext(ctx,
		`SELECT
		   COALESCE(SUM(CASE WHEN event = 'agent.blocked' THEN 1 ELSE 0 END), 0),
		   COALESCE(SUM(CASE WHEN event = 'agent.policy_decision' AND json_extract(data, '$.action') = 'limited' THEN 1 ELSE 0 END), 0),
		   COALESCE(SUM(CASE WHEN event = 'agent.policy_decision' AND json_extract(data, '$.action') = 'challenge' THEN 1 ELSE 0 END), 0),
		   COALESCE(SUM(CASE WHEN event = 'agent.policy_decision' AND json_extract(data, '$.action') = 'allow' THEN 1 ELSE 0 END), 0)
		 FROM audit_logs
		 WHERE site_id = ? AND ts >= ? AND event IN ('agent.blocked', 'agent.policy_decision')`,
		siteID, ms(since))
	var blocked, limited, challenged, allowed int
	if err := row.Scan(&blocked, &limited, &challenged, &allowed); err != nil {
		return nil, fmt.Errorf("sqlite: agent outcome counts: %w", err)
	}
	out["blocked"], out["limited"], out["challenged"], out["allowed"] = blocked, limited, challenged, allowed
	return out, nil
}
