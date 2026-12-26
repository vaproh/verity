package sqlite

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/vaproh/verity/internal/domain"
)

// InsertAudit appends an audit log entry.
func (s *Store) InsertAudit(ctx context.Context, e *domain.AuditLog) error {
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	if e.Level == "" {
		e.Level = "info"
	}
	data := string(e.Data)
	if len(e.Data) == 0 {
		data = "{}"
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO audit_logs(ts, site_id, actor, event, level, message, data) VALUES(?, ?, ?, ?, ?, ?, ?)`,
		ms(e.TS), e.SiteID, e.Actor, e.Event, e.Level, e.Message, data)
	if err != nil {
		return fmt.Errorf("sqlite: insert audit: %w", err)
	}
	if id, err := res.LastInsertId(); err == nil {
		e.ID = id
	}
	return nil
}

// ListAudit returns audit entries newest first with optional site and event filters.
func (s *Store) ListAudit(ctx context.Context, siteID, event string, limit int) ([]domain.AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	q := "SELECT id, ts, site_id, actor, event, level, message, data FROM audit_logs WHERE 1=1"
	var args []any
	if siteID != "" {
		q += " AND site_id = ?"
		args = append(args, siteID)
	} else {
		// Hide internal-site challenge activity from the admin audit view.
		q += " AND site_id NOT IN (SELECT id FROM sites WHERE internal = 1)"
	}
	if event != "" {
		q += " AND event = ?"
		args = append(args, event)
	}
	q += " ORDER BY ts DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: list audit: %w", err)
	}
	defer rows.Close()
	out := make([]domain.AuditLog, 0)
	for rows.Next() {
		var e domain.AuditLog
		var ts int64
		var data string
		if err := rows.Scan(&e.ID, &ts, &e.SiteID, &e.Actor, &e.Event, &e.Level, &e.Message, &data); err != nil {
			return nil, fmt.Errorf("sqlite: scan audit: %w", err)
		}
		e.TS = fromMs(ts)
		e.Data = json.RawMessage(data)
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: list audit: %w", err)
	}
	return out, nil
}

// InsertRateLimitEvent records a rate limit event.
func (s *Store) InsertRateLimitEvent(ctx context.Context, ev *domain.RateLimitEvent) error {
	if ev.TS.IsZero() {
		ev.TS = time.Now()
	}
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO rate_limits(ts, scope, bucket_key, site_id, detail) VALUES(?, ?, ?, ?, ?)",
		ms(ev.TS), ev.Scope, ev.BucketKey, ev.SiteID, ev.Detail)
	if err != nil {
		return fmt.Errorf("sqlite: insert rate limit event: %w", err)
	}
	if id, err := res.LastInsertId(); err == nil {
		ev.ID = id
	}
	return nil
}

// CountEventsSince counts rate limit events matching scope and optional bucket/site since a time.
func (s *Store) CountEventsSince(ctx context.Context, scope, bucketKey, siteID string, since time.Time) (int, error) {
	q := "SELECT COUNT(*) FROM rate_limits WHERE scope = ? AND ts >= ?"
	args := []any{scope, ms(since)}
	if bucketKey != "" {
		q += " AND bucket_key = ?"
		args = append(args, bucketKey)
	}
	if siteID != "" {
		q += " AND site_id = ?"
		args = append(args, siteID)
	} else {
		q += " AND site_id NOT IN (SELECT id FROM sites WHERE internal = 1)"
	}
	var n int
	if err := s.db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		return 0, fmt.Errorf("sqlite: count events: %w", err)
	}
	return n, nil
}

// RiskDecisions returns recent risk.decision audit entries parsed into RiskDecision values.
func (s *Store) RiskDecisions(ctx context.Context, siteID string, limit int) ([]domain.RiskDecision, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	q := "SELECT ts, site_id, data FROM audit_logs WHERE event = 'risk.decision'"
	var args []any
	if siteID != "" {
		q += " AND site_id = ?"
		args = append(args, siteID)
	} else {
		q += " AND site_id NOT IN (SELECT id FROM sites WHERE internal = 1)"
	}
	q += " ORDER BY ts DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: risk decisions: %w", err)
	}
	defer rows.Close()
	out := make([]domain.RiskDecision, 0)
	for rows.Next() {
		var ts int64
		var rowSite, data string
		if err := rows.Scan(&ts, &rowSite, &data); err != nil {
			return nil, fmt.Errorf("sqlite: scan risk decision: %w", err)
		}
		var parsed struct {
			SessionID   string          `json:"session_id"`
			ChallengeID string          `json:"challenge_id"`
			Score       int             `json:"score"`
			Band        string          `json:"band"`
			Action      string          `json:"action"`
			Signals     []domain.Signal `json:"signals"`
			Summary     string          `json:"summary"`
		}
		if err := json.Unmarshal([]byte(data), &parsed); err != nil {
			continue
		}
		out = append(out, domain.RiskDecision{
			TS:          fromMs(ts),
			SiteID:      rowSite,
			SessionID:   parsed.SessionID,
			ChallengeID: parsed.ChallengeID,
			Action:      parsed.Action,
			Score:       parsed.Score,
			Band:        parsed.Band,
			Signals:     parsed.Signals,
			Summary:     parsed.Summary,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: risk decisions: %w", err)
	}
	return out, nil
}
