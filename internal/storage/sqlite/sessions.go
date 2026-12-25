package sqlite

import (
	"context"
	"fmt"
	"time"

	"github.com/vaproh/verity/internal/domain"
)

// CreateSession inserts a session row.
func (s *Store) CreateSession(ctx context.Context, sess *domain.Session) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions(id, site_id, token_hash, ua_hash, ip_hash, created_at, last_seen_at, expires_at,
			verified_count, challenge_count, failed_count)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.SiteID, sess.TokenHash, sess.UAHash, sess.IPHash,
		ms(sess.CreatedAt), ms(sess.LastSeenAt), ms(sess.ExpiresAt),
		sess.VerifiedCount, sess.ChallengeCount, sess.FailedCount)
	if err != nil {
		return fmt.Errorf("sqlite: create session: %w", mapErr(err))
	}
	return nil
}

const sessionCols = `id, site_id, token_hash, ua_hash, ip_hash, created_at, last_seen_at, expires_at,
	verified_count, challenge_count, failed_count`

func scanSession(sc interface{ Scan(dest ...any) error }) (*domain.Session, error) {
	var sess domain.Session
	var created, lastSeen, expires int64
	if err := sc.Scan(&sess.ID, &sess.SiteID, &sess.TokenHash, &sess.UAHash, &sess.IPHash,
		&created, &lastSeen, &expires,
		&sess.VerifiedCount, &sess.ChallengeCount, &sess.FailedCount); err != nil {
		return nil, err
	}
	sess.CreatedAt = fromMs(created)
	sess.LastSeenAt = fromMs(lastSeen)
	sess.ExpiresAt = fromMs(expires)
	return &sess, nil
}

// GetSessionByTokenHash returns the session with the given token hash, even if expired.
func (s *Store) GetSessionByTokenHash(ctx context.Context, hash string) (*domain.Session, error) {
	sess, err := scanSession(s.db.QueryRowContext(ctx,
		"SELECT "+sessionCols+" FROM sessions WHERE token_hash = ?", hash))
	if err != nil {
		return nil, fmt.Errorf("sqlite: get session by token hash: %w", mapErr(err))
	}
	return sess, nil
}

// TouchSession updates last_seen_at without extending expires_at.
func (s *Store) TouchSession(ctx context.Context, id string, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, "UPDATE sessions SET last_seen_at = ? WHERE id = ?", ms(now), id); err != nil {
		return fmt.Errorf("sqlite: touch session: %w", err)
	}
	return nil
}

// IncrementSessionCounters adds deltas to the session counters.
func (s *Store) IncrementSessionCounters(ctx context.Context, id string, verified, challenge, failed int) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE sessions SET verified_count = verified_count + ?, challenge_count = challenge_count + ?, failed_count = failed_count + ? WHERE id = ?",
		verified, challenge, failed, id)
	if err != nil {
		return fmt.Errorf("sqlite: increment session counters: %w", err)
	}
	return nil
}

// SessionStatsSince returns challenge creations and non-verified attempts since the given time.
func (s *Store) SessionStatsSince(ctx context.Context, sessionID string, since time.Time) (domain.SessionStats, error) {
	var stats domain.SessionStats
	sinceMs := ms(since)
	if err := s.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM challenges WHERE session_id = ? AND created_at >= ?",
		sessionID, sinceMs).Scan(&stats.ChallengeCount10m); err != nil {
		return stats, fmt.Errorf("sqlite: session challenge count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM challenges
		 WHERE session_id = ? AND created_at >= ?
		   AND attempts > CASE WHEN state = 'VERIFIED' THEN 1 ELSE 0 END`,
		sessionID, sinceMs).Scan(&stats.FailedCount10m); err != nil {
		return stats, fmt.Errorf("sqlite: session failed count: %w", err)
	}
	return stats, nil
}
