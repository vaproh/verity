package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

func bucketStart(ts, dur int64) int64 {
	m := ts % dur
	if m < 0 {
		m += dur
	}
	return ts - m
}

// percentile returns the linearly interpolated percentile p (0..1) of sorted
// values, or nil when there are no samples.
func percentile(sorted []float64, p float64) *float64 {
	n := len(sorted)
	if n == 0 {
		return nil
	}
	if n == 1 {
		v := sorted[0]
		return &v
	}
	rank := p * float64(n-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo < 0 {
		lo = 0
	}
	if hi >= n {
		hi = n - 1
	}
	v := sorted[lo] + (rank-float64(lo))*(sorted[hi]-sorted[lo])
	return &v
}

func (s *Store) scanBuckets(rows *sql.Rows, apply func(bucket int64, n int)) (int, error) {
	defer rows.Close()
	total := 0
	for rows.Next() {
		var b int64
		var n int
		if err := rows.Scan(&b, &n); err != nil {
			return 0, err
		}
		apply(b, n)
		total += n
	}
	return total, rows.Err()
}

// Analytics aggregates the requested window per docs/API.md.
func (s *Store) Analytics(ctx context.Context, siteID string, fromMs, toMs int64, interval string) (*domain.Analytics, error) {
	if interval != "day" {
		interval = "hour"
	}
	dur := int64(3600000)
	if interval == "day" {
		dur = 86400000
	}

	out := &domain.Analytics{
		From:           fromMs,
		To:             toMs,
		Interval:       interval,
		Series:         make([]domain.AnalyticsPoint, 0),
		ChallengeTypes: make([]domain.ChallengeTypeStat, 0),
		RiskBands:      make([]domain.RiskBandStat, 0),
		TopActions:     make([]domain.ActionStat, 0),
	}

	idx := map[int64]int{}
	if toMs > fromMs {
		start := bucketStart(fromMs, dur)
		end := bucketStart(toMs-1, dur)
		for b := start; b <= end; b += dur {
			idx[b] = len(out.Series)
			out.Series = append(out.Series, domain.AnalyticsPoint{T: b})
		}
	}

	add := func(bucket int64, n int, field func(*domain.AnalyticsPoint, int)) {
		if i, ok := idx[bucketStart(bucket, dur)]; ok {
			field(&out.Series[i], n)
		}
	}

	// Site filter helpers.
	siteCond := ""
	var siteArgs []any
	if siteID != "" {
		siteCond = " AND site_id = ?"
		siteArgs = []any{siteID}
	} else {
		// Internal sites (admin sign-in verification) never contribute to
		// customer-facing analytics totals.
		siteCond = " AND site_id NOT IN (SELECT id FROM sites WHERE internal = 1)"
	}

	// Requests (challenges created in window).
	{
		q := "SELECT (created_at / ?) * ? AS b, COUNT(*) FROM challenges WHERE created_at >= ? AND created_at < ?" + siteCond + " GROUP BY b"
		args := append([]any{dur, dur, fromMs, toMs}, siteArgs...)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics requests: %w", err)
		}
		total, err := s.scanBuckets(rows, func(b int64, n int) {
			add(b, n, func(p *domain.AnalyticsPoint, v int) { p.Requests += v })
		})
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics requests: %w", err)
		}
		out.Totals.Requests = total
	}

	// Challenges issued (non-passive created in window).
	{
		q := "SELECT COUNT(*) FROM challenges WHERE created_at >= ? AND created_at < ? AND provider != 'passive'" + siteCond
		args := append([]any{fromMs, toMs}, siteArgs...)
		if err := s.db.QueryRowContext(ctx, q, args...).Scan(&out.Totals.ChallengesIssued); err != nil {
			return nil, fmt.Errorf("sqlite: analytics challenges_issued: %w", err)
		}
	}

	// Passive approvals (passive challenges verified in window).
	{
		q := "SELECT COUNT(*) FROM challenges WHERE provider = 'passive' AND verified_at IS NOT NULL AND verified_at >= ? AND verified_at < ?" + siteCond
		args := append([]any{fromMs, toMs}, siteArgs...)
		if err := s.db.QueryRowContext(ctx, q, args...).Scan(&out.Totals.PassiveApproved); err != nil {
			return nil, fmt.Errorf("sqlite: analytics passive_approved: %w", err)
		}
	}

	// Verified (non-passive verified in window).
	{
		q := "SELECT (verified_at / ?) * ? AS b, COUNT(*) FROM challenges WHERE provider != 'passive' AND verified_at IS NOT NULL AND verified_at >= ? AND verified_at < ?" + siteCond + " GROUP BY b"
		args := append([]any{dur, dur, fromMs, toMs}, siteArgs...)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics verified: %w", err)
		}
		total, err := s.scanBuckets(rows, func(b int64, n int) {
			add(b, n, func(p *domain.AnalyticsPoint, v int) { p.Verified += v })
		})
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics verified: %w", err)
		}
		out.Totals.Verified = total
	}

	// Failed (EXHAUSTED updated in window).
	{
		q := "SELECT (updated_at / ?) * ? AS b, COUNT(*) FROM challenges WHERE state = 'EXHAUSTED' AND updated_at >= ? AND updated_at < ?" + siteCond + " GROUP BY b"
		args := append([]any{dur, dur, fromMs, toMs}, siteArgs...)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics failed: %w", err)
		}
		total, err := s.scanBuckets(rows, func(b int64, n int) {
			add(b, n, func(p *domain.AnalyticsPoint, v int) { p.Failed += v })
		})
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics failed: %w", err)
		}
		out.Totals.Failed = total
	}

	// Blocked (risk.blocked audit logs in window).
	{
		q := "SELECT (ts / ?) * ? AS b, COUNT(*) FROM audit_logs WHERE event = 'risk.blocked' AND ts >= ? AND ts < ?" + siteCond + " GROUP BY b"
		args := append([]any{dur, dur, fromMs, toMs}, siteArgs...)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics blocked: %w", err)
		}
		total, err := s.scanBuckets(rows, func(b int64, n int) {
			add(b, n, func(p *domain.AnalyticsPoint, v int) { p.Blocked += v })
		})
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics blocked: %w", err)
		}
		out.Totals.Blocked = total
	}

	// Rate limited (throttling scopes in window).
	{
		q := `SELECT (ts / ?) * ? AS b, COUNT(*) FROM rate_limits
		      WHERE scope IN ('challenge', 'verify', 'siteverify', 'login') AND ts >= ? AND ts < ?` + siteCond + " GROUP BY b"
		args := append([]any{dur, dur, fromMs, toMs}, siteArgs...)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics rate_limited: %w", err)
		}
		total, err := s.scanBuckets(rows, func(b int64, n int) {
			add(b, n, func(p *domain.AnalyticsPoint, v int) { p.RateLimited += v })
		})
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics rate_limited: %w", err)
		}
		out.Totals.RateLimited = total
		out.RateLimitEvents = total
	}

	if v := out.Totals.Verified + out.Totals.Failed; v > 0 {
		out.Totals.SuccessRate = float64(out.Totals.Verified) / float64(v)
	}

	// Per-provider challenge stats (excludes passive).
	{
		q := `SELECT provider,
			COALESCE(SUM(CASE WHEN created_at >= ? AND created_at < ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN verified_at IS NOT NULL AND verified_at >= ? AND verified_at < ? THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN state = 'EXHAUSTED' AND updated_at >= ? AND updated_at < ? THEN 1 ELSE 0 END), 0),
			AVG(CASE WHEN verify_ms IS NOT NULL AND created_at >= ? AND created_at < ? THEN verify_ms END)
			FROM challenges
			WHERE provider != 'passive'` + siteCond + `
			  AND ((created_at >= ? AND created_at < ?)
			    OR (verified_at IS NOT NULL AND verified_at >= ? AND verified_at < ?)
			    OR (state = 'EXHAUSTED' AND updated_at >= ? AND updated_at < ?))
			GROUP BY provider`
		args := []any{fromMs, toMs, fromMs, toMs, fromMs, toMs, fromMs, toMs}
		args = append(args, siteArgs...)
		args = append(args, fromMs, toMs, fromMs, toMs, fromMs, toMs)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics challenge_types: %w", err)
		}
		for rows.Next() {
			var st domain.ChallengeTypeStat
			var avg sql.NullFloat64
			if err := rows.Scan(&st.Type, &st.Issued, &st.Verified, &st.Failed, &avg); err != nil {
				rows.Close()
				return nil, fmt.Errorf("sqlite: scan challenge type: %w", err)
			}
			if avg.Valid {
				st.AvgVerifyMS = avg.Float64
			}
			if st.Issued > 0 || st.Verified > 0 || st.Failed > 0 {
				out.ChallengeTypes = append(out.ChallengeTypes, st)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("sqlite: analytics challenge_types: %w", err)
		}
		rows.Close()

		// Completion samples per provider (verified in window, issued time known).
		q = `SELECT provider, (verified_at - issued_at) FROM challenges
		     WHERE provider != 'passive' AND verified_at IS NOT NULL
		       AND verified_at >= ? AND verified_at < ? AND issued_at IS NOT NULL` + siteCond
		args = append([]any{fromMs, toMs}, siteArgs...)
		rows, err = s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics type completion: %w", err)
		}
		samples := map[string][]float64{}
		for rows.Next() {
			var provider string
			var msVal int64
			if err := rows.Scan(&provider, &msVal); err != nil {
				rows.Close()
				return nil, fmt.Errorf("sqlite: scan type completion: %w", err)
			}
			samples[provider] = append(samples[provider], float64(msVal))
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("sqlite: analytics type completion: %w", err)
		}
		rows.Close()
		for i := range out.ChallengeTypes {
			smp := samples[out.ChallengeTypes[i].Type]
			sort.Float64s(smp)
			out.ChallengeTypes[i].P50CompletionMS = percentile(smp, 0.50)
			out.ChallengeTypes[i].P95CompletionMS = percentile(smp, 0.95)
		}
		sort.SliceStable(out.ChallengeTypes, func(i, j int) bool {
			if out.ChallengeTypes[i].Issued != out.ChallengeTypes[j].Issued {
				return out.ChallengeTypes[i].Issued > out.ChallengeTypes[j].Issued
			}
			return out.ChallengeTypes[i].Type < out.ChallengeTypes[j].Type
		})
	}

	// Risk bands of challenges created in window.
	{
		q := "SELECT risk_band, COUNT(*) FROM challenges WHERE created_at >= ? AND created_at < ? AND risk_band != ''" + siteCond +
			" GROUP BY risk_band ORDER BY COUNT(*) DESC, risk_band ASC"
		args := append([]any{fromMs, toMs}, siteArgs...)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics risk_bands: %w", err)
		}
		for rows.Next() {
			var st domain.RiskBandStat
			if err := rows.Scan(&st.Band, &st.Count); err != nil {
				rows.Close()
				return nil, fmt.Errorf("sqlite: scan risk band: %w", err)
			}
			out.RiskBands = append(out.RiskBands, st)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("sqlite: analytics risk_bands: %w", err)
		}
		rows.Close()
	}

	// Verify latency (all challenges with verify_ms, created in window).
	{
		q := "SELECT verify_ms FROM challenges WHERE verify_ms IS NOT NULL AND created_at >= ? AND created_at < ?" + siteCond
		args := append([]any{fromMs, toMs}, siteArgs...)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics latency: %w", err)
		}
		var vals []float64
		for rows.Next() {
			var v float64
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return nil, fmt.Errorf("sqlite: scan latency: %w", err)
			}
			vals = append(vals, v)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("sqlite: analytics latency: %w", err)
		}
		rows.Close()
		sort.Float64s(vals)
		out.Latency.VerifyP50MS = percentile(vals, 0.50)
		out.Latency.VerifyP95MS = percentile(vals, 0.95)
	}

	// Completion time (non-passive verified with issued_at, created in window).
	{
		q := `SELECT (verified_at - issued_at) FROM challenges
		      WHERE provider != 'passive' AND verified_at IS NOT NULL AND issued_at IS NOT NULL
		        AND created_at >= ? AND created_at < ?` + siteCond
		args := append([]any{fromMs, toMs}, siteArgs...)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics completion: %w", err)
		}
		var vals []float64
		for rows.Next() {
			var v float64
			if err := rows.Scan(&v); err != nil {
				rows.Close()
				return nil, fmt.Errorf("sqlite: scan completion: %w", err)
			}
			vals = append(vals, v)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("sqlite: analytics completion: %w", err)
		}
		rows.Close()
		sort.Float64s(vals)
		out.Completion.P50MS = percentile(vals, 0.50)
		out.Completion.P95MS = percentile(vals, 0.95)
	}

	// Top actions (challenges created in window, including passive).
	{
		q := "SELECT action, COUNT(*) FROM challenges WHERE created_at >= ? AND created_at < ? AND action != ''" + siteCond +
			" GROUP BY action ORDER BY COUNT(*) DESC, action ASC LIMIT 5"
		args := append([]any{fromMs, toMs}, siteArgs...)
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			return nil, fmt.Errorf("sqlite: analytics top_actions: %w", err)
		}
		for rows.Next() {
			var st domain.ActionStat
			if err := rows.Scan(&st.Action, &st.Count); err != nil {
				rows.Close()
				return nil, fmt.Errorf("sqlite: scan top action: %w", err)
			}
			out.TopActions = append(out.TopActions, st)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("sqlite: analytics top_actions: %w", err)
		}
		rows.Close()
	}

	return out, nil
}

// SiteStats24h returns 24-hour counters for a site.
func (s *Store) SiteStats24h(ctx context.Context, siteID string, now time.Time) (storage.SiteStats24h, error) {
	var st storage.SiteStats24h
	since := ms(now.Add(-24 * time.Hour))
	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM challenges WHERE site_id = ? AND created_at >= ?",
		siteID, since).Scan(&st.Requests24h); err != nil {
		return st, fmt.Errorf("sqlite: site stats requests: %w", err)
	}
	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM challenges WHERE site_id = ? AND provider != 'passive' AND verified_at IS NOT NULL AND verified_at >= ?",
		siteID, since).Scan(&st.Verified24h); err != nil {
		return st, fmt.Errorf("sqlite: site stats verified: %w", err)
	}
	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM challenges WHERE site_id = ? AND provider = 'passive' AND verified_at IS NOT NULL AND verified_at >= ?",
		siteID, since).Scan(&st.Passive24h); err != nil {
		return st, fmt.Errorf("sqlite: site stats passive: %w", err)
	}
	return st, nil
}

// Cleanup removes expired data older than the retention window in one transaction.
func (s *Store) Cleanup(ctx context.Context, now time.Time, retentionDays int) error {
	nowMs := ms(now)
	const day = int64(86400000)
	retentionCutoff := nowMs - int64(retentionDays)*day
	tokenCutoff := nowMs - day

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin cleanup: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmts := []struct {
		what string
		sql  string
		args []any
	}{
		{"expired tokens", "DELETE FROM verification_tokens WHERE expires_at < ?", []any{tokenCutoff}},
		{"old challenges", "DELETE FROM challenges WHERE created_at < ?", []any{retentionCutoff}},
		{"expired sessions", `DELETE FROM sessions WHERE expires_at < ?
			AND id NOT IN (SELECT session_id FROM challenges)`, []any{retentionCutoff}},
		{"old audit logs", "DELETE FROM audit_logs WHERE ts < ?", []any{retentionCutoff}},
		{"old rate limits", "DELETE FROM rate_limits WHERE ts < ?", []any{nowMs - 7*day}},
		{"stale open challenges", `DELETE FROM challenges
			WHERE (state IN ('CREATED', 'ISSUED', 'FAILED') AND expires_at < ?)
			   OR (state = 'VERIFYING' AND COALESCE(verify_started_at, created_at) < ?)`, []any{tokenCutoff, nowMs - 10*60*1000}},
		{"expired tickets", "DELETE FROM tickets_used WHERE expires_at <= ?", []any{nowMs}},
		{"old usage counters", "DELETE FROM usage_counters WHERE updated_at < ?", []any{nowMs - 7*day}},
		{"old client states", "DELETE FROM client_states WHERE updated_at < ?", []any{nowMs - 30*day}},
	}
	for _, st := range stmts {
		if _, err := tx.ExecContext(ctx, st.sql, st.args...); err != nil {
			return fmt.Errorf("sqlite: cleanup %s: %w", st.what, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit cleanup: %w", err)
	}
	return nil
}
