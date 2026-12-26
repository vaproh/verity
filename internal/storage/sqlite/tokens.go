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

const tokenCols = `t.id, t.token_hash, t.site_id, t.challenge_id, t.session_id, t.action, t.hostname,
	t.created_at, t.expires_at, t.consumed_at, c.provider,
	t.assurance, t.bind_remoteip, t.remote_ip_hash, t.access, t.agent_class, t.agent_crawler, t.agent_verified`

func scanToken(sc interface{ Scan(dest ...any) error }) (*domain.VerificationToken, error) {
	var tok domain.VerificationToken
	var created, expires int64
	var consumed sql.NullInt64
	var agentVerified int
	if err := sc.Scan(&tok.ID, &tok.TokenHash, &tok.SiteID, &tok.ChallengeID, &tok.SessionID,
		&tok.Action, &tok.Hostname, &created, &expires, &consumed, &tok.Provider,
		&tok.Assurance, &tok.BindRemoteIP, &tok.RemoteIPHash, &tok.Access, &tok.AgentClass, &tok.AgentCrawler, &agentVerified); err != nil {
		return nil, err
	}
	tok.AgentVerified = agentVerified != 0
	tok.CreatedAt = fromMs(created)
	tok.ExpiresAt = fromMs(expires)
	tok.ConsumedAt = nullTimePtr(consumed)
	return &tok, nil
}

func getTokenByHash(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, tokenHash string) (*domain.VerificationToken, error) {
	tok, err := scanToken(q.QueryRowContext(ctx,
		"SELECT "+tokenCols+" FROM verification_tokens t JOIN challenges c ON c.id = t.challenge_id WHERE t.token_hash = ?",
		tokenHash))
	if err != nil {
		return nil, mapErr(err)
	}
	return tok, nil
}

// ConsumeToken atomically redeems a verification token for a site.
func (s *Store) ConsumeToken(ctx context.Context, tokenHash, siteID string, now time.Time, ipHash string) (storage.ConsumeResult, error) {
	nowMs := ms(now)
	res, err := s.db.ExecContext(ctx,
		`UPDATE verification_tokens SET consumed_at = ?, consumed_ip_hash = ?
		 WHERE token_hash = ? AND site_id = ? AND consumed_at IS NULL AND expires_at > ?`,
		nowMs, ipHash, tokenHash, siteID, nowMs)
	if err != nil {
		return storage.ConsumeResult{}, fmt.Errorf("sqlite: consume token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return storage.ConsumeResult{}, fmt.Errorf("sqlite: consume token: %w", err)
	}
	if n == 1 {
		tok, err := getTokenByHash(ctx, s.db, tokenHash)
		if err != nil {
			return storage.ConsumeResult{}, fmt.Errorf("sqlite: load consumed token: %w", err)
		}
		return storage.ConsumeResult{Status: storage.ConsumeOK, Token: tok}, nil
	}
	tok, err := getTokenByHash(ctx, s.db, tokenHash)
	if errors.Is(err, storage.ErrNotFound) {
		return storage.ConsumeResult{Status: storage.ConsumeNotFound}, nil
	}
	if err != nil {
		return storage.ConsumeResult{}, fmt.Errorf("sqlite: load token: %w", err)
	}
	switch {
	case tok.SiteID != siteID:
		return storage.ConsumeResult{Status: storage.ConsumeWrongSite, Token: tok}, nil
	case tok.ConsumedAt != nil:
		return storage.ConsumeResult{Status: storage.ConsumeAlreadyUsed, Token: tok}, nil
	default:
		return storage.ConsumeResult{Status: storage.ConsumeExpired, Token: tok}, nil
	}
}
