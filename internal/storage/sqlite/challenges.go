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

const challengeCols = `id, site_id, session_id, provider, state, action, hostname, payload, public_payload,
	attempts, max_attempts, difficulty, risk_score, risk_band,
	created_at, issued_at, verified_at, verify_started_at, verify_ms, expires_at, updated_at,
	client_hash, assurance`

func jsonOrEmpty(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	return string(raw)
}

func rawCopy(b []byte) json.RawMessage {
	if b == nil {
		return nil
	}
	out := make(json.RawMessage, len(b))
	copy(out, b)
	return out
}

func scanChallenge(sc interface{ Scan(dest ...any) error }) (*domain.Challenge, error) {
	var ch domain.Challenge
	var state, payload, publicPayload string
	var created, expires, updated int64
	var issued, verified, verifyStarted, verifyMS sql.NullInt64
	if err := sc.Scan(&ch.ID, &ch.SiteID, &ch.SessionID, &ch.Provider, &state, &ch.Action, &ch.Hostname,
		&payload, &publicPayload, &ch.Attempts, &ch.MaxAttempts, &ch.Difficulty, &ch.RiskScore, &ch.RiskBand,
		&created, &issued, &verified, &verifyStarted, &verifyMS, &expires, &updated,
		&ch.ClientHash, &ch.Assurance); err != nil {
		return nil, err
	}
	ch.State = domain.ChallengeState(state)
	ch.Payload = json.RawMessage(payload)
	ch.PublicPayload = json.RawMessage(publicPayload)
	ch.CreatedAt = fromMs(created)
	ch.IssuedAt = nullTimePtr(issued)
	ch.VerifiedAt = nullTimePtr(verified)
	ch.VerifyStartedAt = nullTimePtr(verifyStarted)
	if verifyMS.Valid {
		v := int(verifyMS.Int64)
		ch.VerifyMS = &v
	}
	ch.ExpiresAt = fromMs(expires)
	ch.UpdatedAt = fromMs(updated)
	return &ch, nil
}

// CreateChallenge inserts a challenge with the state given by the caller.
func (s *Store) CreateChallenge(ctx context.Context, ch *domain.Challenge) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO challenges(`+challengeCols+`)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		ch.ID, ch.SiteID, ch.SessionID, ch.Provider, string(ch.State), ch.Action, ch.Hostname,
		jsonOrEmpty(ch.Payload), jsonOrEmpty(ch.PublicPayload),
		ch.Attempts, ch.MaxAttempts, ch.Difficulty, ch.RiskScore, ch.RiskBand,
		ms(ch.CreatedAt), timePtrMs(ch.IssuedAt), timePtrMs(ch.VerifiedAt), timePtrMs(ch.VerifyStartedAt), intPtrNull(ch.VerifyMS),
		ms(ch.ExpiresAt), ms(ch.UpdatedAt), ch.ClientHash, ch.Assurance)
	if err != nil {
		return fmt.Errorf("sqlite: create challenge: %w", mapErr(err))
	}
	return nil
}

// GetChallenge returns the challenge or storage.ErrNotFound.
func (s *Store) GetChallenge(ctx context.Context, id string) (*domain.Challenge, error) {
	ch, err := scanChallenge(s.db.QueryRowContext(ctx,
		"SELECT "+challengeCols+" FROM challenges WHERE id = ?", id))
	if err != nil {
		return nil, fmt.Errorf("sqlite: get challenge %q: %w", id, mapErr(err))
	}
	return ch, nil
}

// MarkChallengeIssued transitions CREATED → ISSUED and bumps session counters.
func (s *Store) MarkChallengeIssued(ctx context.Context, id string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin mark issued: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	nowMs := ms(now)
	res, err := tx.ExecContext(ctx,
		"UPDATE challenges SET state = 'ISSUED', issued_at = ?, updated_at = ? WHERE id = ? AND state = 'CREATED'",
		nowMs, nowMs, id)
	if err != nil {
		return fmt.Errorf("sqlite: mark challenge issued: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: mark challenge issued: %w", err)
	}
	if n == 0 {
		var state string
		err := tx.QueryRowContext(ctx, "SELECT state FROM challenges WHERE id = ?", id).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("sqlite: mark challenge %q issued: %w", id, storage.ErrNotFound)
		}
		if err != nil {
			return fmt.Errorf("sqlite: mark challenge issued: %w", err)
		}
		return fmt.Errorf("sqlite: challenge %q cannot be issued from state %s", id, state)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sessions SET challenge_count = challenge_count + 1, last_seen_at = ?
		 WHERE id = (SELECT session_id FROM challenges WHERE id = ?)`, nowMs, id); err != nil {
		return fmt.Errorf("sqlite: mark issued session counters: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit mark issued: %w", err)
	}
	return nil
}

// ExpireChallengeIfOpen transitions an open challenge to EXPIRED when past its expiry.
func (s *Store) ExpireChallengeIfOpen(ctx context.Context, id string, now time.Time) (bool, error) {
	nowMs := ms(now)
	res, err := s.db.ExecContext(ctx,
		`UPDATE challenges SET state = 'EXPIRED', updated_at = ?
		 WHERE id = ? AND (state IN ('CREATED', 'ISSUED', 'FAILED') OR (state = 'VERIFYING' AND COALESCE(verify_started_at, created_at) < ?))
		   AND expires_at <= ?`,
		nowMs, id, nowMs-60_000, nowMs)
	if err != nil {
		return false, fmt.Errorf("sqlite: expire challenge: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: expire challenge: %w", err)
	}
	return n > 0, nil
}

// ExpireChallenge transitions an open challenge to EXPIRED unconditionally.
func (s *Store) ExpireChallenge(ctx context.Context, id string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE challenges SET state = 'EXPIRED', updated_at = ?
		 WHERE id = ? AND state IN ('CREATED', 'ISSUED', 'FAILED')`,
		ms(now), id)
	if err != nil {
		return false, fmt.Errorf("sqlite: expire challenge: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: expire challenge: %w", err)
	}
	return n > 0, nil
}

// BeginChallengeVerify atomically moves ISSUED or FAILED → VERIFYING and increments attempts.
func (s *Store) BeginChallengeVerify(ctx context.Context, id string, now time.Time) (bool, error) {
	nowMs := ms(now)
	res, err := s.db.ExecContext(ctx,
		`UPDATE challenges SET state = 'VERIFYING', attempts = attempts + 1, verify_started_at = ?, updated_at = ?
		 WHERE id = ? AND state IN ('ISSUED', 'FAILED') AND attempts < max_attempts AND expires_at > ?`,
		nowMs, nowMs, id, nowMs)
	if err != nil {
		return false, fmt.Errorf("sqlite: begin challenge verify: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: begin challenge verify: %w", err)
	}
	return n == 1, nil
}

// AbortChallengeVerify releases a stuck VERIFYING challenge after an
// interrupted or failed verification, without touching session counters.
func (s *Store) AbortChallengeVerify(ctx context.Context, id string, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE challenges SET state = CASE WHEN attempts >= max_attempts THEN 'EXHAUSTED' ELSE 'FAILED' END, updated_at = ?
		 WHERE id = ? AND state = 'VERIFYING'`,
		ms(now), id)
	if err != nil {
		return false, fmt.Errorf("sqlite: abort challenge verify: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sqlite: abort challenge verify: %w", err)
	}
	return n > 0, nil
}

// FailChallengeVerify transitions VERIFYING → FAILED or EXHAUSTED and records session failure.
func (s *Store) FailChallengeVerify(ctx context.Context, id string, now time.Time, exhausted bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin fail verify: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	target := string(domain.StateFailed)
	if exhausted {
		target = string(domain.StateExhausted)
	}
	nowMs := ms(now)
	res, err := tx.ExecContext(ctx,
		"UPDATE challenges SET state = ?, updated_at = ? WHERE id = ? AND state = 'VERIFYING'",
		target, nowMs, id)
	if err != nil {
		return fmt.Errorf("sqlite: fail challenge verify: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: fail challenge verify: %w", err)
	}
	if n != 1 {
		var state string
		qerr := tx.QueryRowContext(ctx, "SELECT state FROM challenges WHERE id = ?", id).Scan(&state)
		if errors.Is(qerr, sql.ErrNoRows) {
			return fmt.Errorf("sqlite: fail challenge %q: %w", id, storage.ErrNotFound)
		}
		if qerr != nil {
			return fmt.Errorf("sqlite: fail challenge verify: %w", qerr)
		}
		return fmt.Errorf("sqlite: challenge %q is not VERIFYING (state %s)", id, state)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sessions SET failed_count = failed_count + 1, last_seen_at = MAX(last_seen_at, ?)
		 WHERE id = (SELECT session_id FROM challenges WHERE id = ?)`, nowMs, id); err != nil {
		return fmt.Errorf("sqlite: fail verify session counters: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit fail verify: %w", err)
	}
	return nil
}

func validateTokenInsert(ch *domain.Challenge, tok *domain.VerificationToken, now time.Time) error {
	if ch == nil || tok == nil {
		return errors.New("sqlite: token insert: nil challenge or token")
	}
	if tok.ID == "" || tok.TokenHash == "" {
		return errors.New("sqlite: token insert: token id and token hash are required")
	}
	if tok.ExpiresAt.IsZero() {
		return errors.New("sqlite: token insert: token expiry is required")
	}
	_ = now
	return nil
}

func insertToken(ctx context.Context, tx *sql.Tx, ch *domain.Challenge, tok *domain.VerificationToken, now time.Time) error {
	siteID := tok.SiteID
	if siteID == "" {
		siteID = ch.SiteID
	}
	sessionID := tok.SessionID
	if sessionID == "" {
		sessionID = ch.SessionID
	}
	action := tok.Action
	if action == "" {
		action = ch.Action
	}
	hostname := tok.Hostname
	if hostname == "" {
		hostname = ch.Hostname
	}
	createdAt := tok.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	agentVerified := 0
	if tok.AgentVerified {
		agentVerified = 1
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO verification_tokens(id, token_hash, site_id, challenge_id, session_id, action, hostname,
			created_at, expires_at, consumed_at, consumed_ip_hash, assurance, bind_remoteip, remote_ip_hash,
			access, agent_class, agent_crawler, agent_verified)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)`,
		tok.ID, tok.TokenHash, siteID, ch.ID, sessionID, action, hostname,
		ms(createdAt), ms(tok.ExpiresAt), timePtrMs(tok.ConsumedAt),
		tok.Assurance, tok.BindRemoteIP, tok.RemoteIPHash, tok.Access, tok.AgentClass, tok.AgentCrawler, agentVerified)
	if err != nil {
		return mapErr(err)
	}
	return nil
}

// CompleteChallengeVerify atomically verifies a VERIFYING challenge and inserts its token.
func (s *Store) CompleteChallengeVerify(ctx context.Context, ch *domain.Challenge, tok *domain.VerificationToken, now time.Time, verifyMS int) error {
	if err := validateTokenInsert(ch, tok, now); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin complete verify: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	nowMs := ms(now)
	res, err := tx.ExecContext(ctx,
		`UPDATE challenges SET state = 'VERIFIED', verified_at = ?, verify_ms = ?, risk_score = ?, risk_band = ?, updated_at = ?
		 WHERE id = ? AND state = 'VERIFYING'`,
		nowMs, verifyMS, ch.RiskScore, ch.RiskBand, nowMs, ch.ID)
	if err != nil {
		return fmt.Errorf("sqlite: complete challenge verify: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: complete challenge verify: %w", err)
	}
	if n != 1 {
		var state string
		qerr := tx.QueryRowContext(ctx, "SELECT state FROM challenges WHERE id = ?", ch.ID).Scan(&state)
		if errors.Is(qerr, sql.ErrNoRows) {
			return fmt.Errorf("sqlite: complete challenge %q: %w", ch.ID, storage.ErrNotFound)
		}
		if qerr != nil {
			return fmt.Errorf("sqlite: complete challenge verify: %w", qerr)
		}
		return fmt.Errorf("sqlite: challenge %q is not VERIFYING (state %s)", ch.ID, state)
	}
	if err := insertToken(ctx, tx, ch, tok, now); err != nil {
		return fmt.Errorf("sqlite: insert verification token: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sessions SET verified_count = verified_count + 1, last_seen_at = MAX(last_seen_at, ?) WHERE id = ?`,
		nowMs, ch.SessionID); err != nil {
		return fmt.Errorf("sqlite: complete verify session counters: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit complete verify: %w", wrapConflict(err))
	}
	return nil
}

// CompletePassiveChallenge runs the whole passive lifecycle in one transaction.
func (s *Store) CompletePassiveChallenge(ctx context.Context, ch *domain.Challenge, tok *domain.VerificationToken, now time.Time) error {
	if err := validateTokenInsert(ch, tok, now); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlite: begin complete passive: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	nowMs := ms(now)
	res, err := tx.ExecContext(ctx,
		`UPDATE challenges SET state = 'VERIFIED', issued_at = COALESCE(issued_at, ?), verified_at = ?, updated_at = ?
		 WHERE id = ? AND state = 'CREATED' AND expires_at > ?`,
		nowMs, nowMs, nowMs, ch.ID, nowMs)
	if err != nil {
		return fmt.Errorf("sqlite: complete passive challenge: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("sqlite: complete passive challenge: %w", err)
	}
	if n != 1 {
		var state string
		qerr := tx.QueryRowContext(ctx, "SELECT state FROM challenges WHERE id = ?", ch.ID).Scan(&state)
		if errors.Is(qerr, sql.ErrNoRows) {
			return fmt.Errorf("sqlite: complete passive challenge %q: %w", ch.ID, storage.ErrNotFound)
		}
		if qerr != nil {
			return fmt.Errorf("sqlite: complete passive challenge: %w", qerr)
		}
		return fmt.Errorf("sqlite: challenge %q cannot complete passively from state %s", ch.ID, state)
	}
	if err := insertToken(ctx, tx, ch, tok, now); err != nil {
		return fmt.Errorf("sqlite: insert verification token: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sessions SET verified_count = verified_count + 1, challenge_count = challenge_count + 1,
			last_seen_at = MAX(last_seen_at, ?) WHERE id = ?`,
		nowMs, ch.SessionID); err != nil {
		return fmt.Errorf("sqlite: complete passive session counters: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sqlite: commit complete passive: %w", wrapConflict(err))
	}
	return nil
}
