package sqlite

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/vaproh/verity/internal/domain"
)

func insertSessionTx(ctx context.Context, tx *sql.Tx, sess *domain.Session) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO sessions(id, site_id, token_hash, ua_hash, ip_hash, created_at, last_seen_at, expires_at,
			verified_count, challenge_count, failed_count)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.SiteID, sess.TokenHash, sess.UAHash, sess.IPHash,
		ms(sess.CreatedAt), ms(sess.LastSeenAt), ms(sess.ExpiresAt),
		sess.VerifiedCount, sess.ChallengeCount, sess.FailedCount)
	if err != nil {
		return fmt.Errorf("sqlite: insert session: %w", mapErr(err))
	}
	return nil
}

func insertChallengeTx(ctx context.Context, tx *sql.Tx, ch *domain.Challenge) error {
	nowMs := ms(ch.UpdatedAt)
	if ch.UpdatedAt.IsZero() {
		nowMs = ms(ch.CreatedAt)
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO challenges(`+challengeCols+`)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ch.ID, ch.SiteID, ch.SessionID, ch.Provider, string(ch.State), ch.Action, ch.Hostname,
		jsonOrEmpty(ch.Payload), jsonOrEmpty(ch.PublicPayload),
		ch.Attempts, ch.MaxAttempts, ch.Difficulty, ch.RiskScore, ch.RiskBand,
		ms(ch.CreatedAt), timePtrMs(ch.IssuedAt), timePtrMs(ch.VerifiedAt), timePtrMs(ch.VerifyStartedAt), intPtrNull(ch.VerifyMS),
		ms(ch.ExpiresAt), nowMs, ch.ClientHash, ch.Assurance)
	if err != nil {
		return fmt.Errorf("sqlite: insert challenge: %w", mapErr(err))
	}
	return nil
}

func insertAuditsTx(ctx context.Context, tx *sql.Tx, entries []*domain.AuditLog) error {
	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO audit_logs(ts, site_id, actor, event, level, message, data) VALUES(?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("sqlite: prepare audit insert: %w", err)
	}
	defer stmt.Close()
	for _, e := range entries {
		if e == nil {
			continue
		}
		ts := e.TS
		if ts.IsZero() {
			ts = time.Now()
		}
		level := e.Level
		if level == "" {
			level = "info"
		}
		data := string(e.Data)
		if len(e.Data) == 0 {
			data = "{}"
		}
		res, err := stmt.ExecContext(ctx, ms(ts), e.SiteID, e.Actor, e.Event, level, e.Message, data)
		if err != nil {
			return fmt.Errorf("sqlite: insert audit: %w", err)
		}
		if id, err := res.LastInsertId(); err == nil {
			e.ID = id
		}
	}
	return nil
}

// InsertAudits inserts several audit entries in a single transaction.
func (s *Store) InsertAudits(ctx context.Context, entries []*domain.AuditLog) error {
	if len(entries) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin insert audits: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertAuditsTx(ctx, tx, entries); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit insert audits: %w", wrapConflict(err))
	}
	return nil
}

// CreateIssuedChallenge inserts an optional new session, the challenge, the
// CREATED → ISSUED transition, session counters and audits in one transaction.
func (s *Store) CreateIssuedChallenge(ctx context.Context, newSession *domain.Session, ch *domain.Challenge, audits []*domain.AuditLog, now time.Time) error {
	nowMs := ms(now)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin create issued challenge: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if newSession != nil {
		if err := insertSessionTx(ctx, tx, newSession); err != nil {
			return err
		}
	}
	chCopy := *ch
	chCopy.State = domain.StateCreated
	chCopy.IssuedAt = nil
	if chCopy.UpdatedAt.IsZero() {
		chCopy.UpdatedAt = now
	}
	if err := insertChallengeTx(ctx, tx, &chCopy); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE challenges SET state = 'ISSUED', issued_at = ?, updated_at = ? WHERE id = ? AND state = 'CREATED'`,
		nowMs, nowMs, ch.ID)
	if err != nil {
		return fmt.Errorf("sqlite: issue challenge: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("sqlite: challenge %q could not transition CREATED → ISSUED", ch.ID)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sessions SET challenge_count = challenge_count + 1, last_seen_at = MAX(last_seen_at, ?) WHERE id = ?`,
		nowMs, ch.SessionID); err != nil {
		return fmt.Errorf("sqlite: update session counters: %w", err)
	}
	if err := insertAuditsTx(ctx, tx, audits); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit create issued challenge: %w", wrapConflict(err))
	}
	ch.State = domain.StateIssued
	return nil
}

// CreatePassiveVerification inserts an optional new session, the challenge in
// VERIFIED state, its verification token, session counters and audits in one
// transaction. The CREATED → ISSUED → VERIFYING → VERIFIED lifecycle completes
// atomically, so no partially verified state is ever visible.
func (s *Store) CreatePassiveVerification(ctx context.Context, newSession *domain.Session, ch *domain.Challenge, tok *domain.VerificationToken, audits []*domain.AuditLog, now time.Time) error {
	if err := validateTokenInsert(ch, tok, now); err != nil {
		return err
	}
	nowMs := ms(now)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin passive verification: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if newSession != nil {
		if err := insertSessionTx(ctx, tx, newSession); err != nil {
			return err
		}
	}
	chCopy := *ch
	chCopy.State = domain.StateCreated
	chCopy.IssuedAt = nil
	chCopy.VerifiedAt = nil
	if chCopy.UpdatedAt.IsZero() {
		chCopy.UpdatedAt = now
	}
	if err := insertChallengeTx(ctx, tx, &chCopy); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx,
		`UPDATE challenges SET state = 'VERIFIED', issued_at = ?, verified_at = ?, updated_at = ?
		 WHERE id = ? AND state = 'CREATED' AND expires_at > ?`,
		nowMs, nowMs, nowMs, ch.ID, nowMs)
	if err != nil {
		return fmt.Errorf("sqlite: complete passive challenge: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("sqlite: challenge %q could not complete passively", ch.ID)
	}
	if err := insertToken(ctx, tx, ch, tok, now); err != nil {
		return fmt.Errorf("sqlite: insert verification token: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sessions SET verified_count = verified_count + 1, challenge_count = challenge_count + 1,
			last_seen_at = MAX(last_seen_at, ?) WHERE id = ?`,
		nowMs, ch.SessionID); err != nil {
		return fmt.Errorf("sqlite: update session counters: %w", err)
	}
	if err := insertAuditsTx(ctx, tx, audits); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit passive verification: %w", wrapConflict(err))
	}
	ch.State = domain.StateVerified
	return nil
}
