package sqlite

import (
	"context"
	"fmt"
	"time"

	"github.com/vaproh/verity/internal/storage"
)

// PublicArenaStats aggregates the last-window counters in one read-only query.
// Counts are coarse and exclude the hidden internal admin sign-in site, matching
// the customer-facing analytics totals. See storage.ArenaStats for definitions.
func (s *Store) PublicArenaStats(ctx context.Context, since time.Time) (storage.ArenaStats, error) {
	var st storage.ArenaStats
	sinceMs := ms(since)
	const notInternal = "site_id NOT IN (SELECT id FROM sites WHERE internal = 1)"
	err := s.db.QueryRowContext(ctx, `
		SELECT
			(SELECT COUNT(*) FROM challenges
			  WHERE created_at >= ? AND `+notInternal+`),
			(SELECT COUNT(*) FROM challenges
			  WHERE state = 'VERIFIED' AND verified_at >= ? AND provider != 'passive' AND `+notInternal+`),
			(SELECT COUNT(*) FROM verification_tokens
			  WHERE consumed_at >= ? AND `+notInternal+`),
			(SELECT COUNT(*) FROM audit_logs
			  WHERE event = 'risk.blocked' AND ts >= ? AND `+notInternal+`),
			(SELECT COUNT(*) FROM audit_logs
			  WHERE event = 'agent.blocked' AND ts >= ? AND `+notInternal+`),
			(SELECT COUNT(*) FROM audit_logs
			  WHERE event = 'agent.policy_decision' AND ts >= ? AND data LIKE '%"access":"limited"%' AND `+notInternal+`),
			(SELECT COUNT(*) FROM audit_logs
			  WHERE event = 'integrity.canary_hit' AND ts >= ? AND `+notInternal+`)`,
		sinceMs, sinceMs, sinceMs, sinceMs, sinceMs, sinceMs, sinceMs,
	).Scan(
		&st.ChallengesCreated, &st.ChallengesVerified, &st.TokensVerified,
		&st.Blocked, &st.AgentBlocked, &st.AgentLimited, &st.IntegrityHits,
	)
	if err != nil {
		return st, fmt.Errorf("sqlite: public arena stats: %w", err)
	}
	return st, nil
}
