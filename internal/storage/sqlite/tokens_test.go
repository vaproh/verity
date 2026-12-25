package sqlite

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

// makeVerifiedToken creates a verified passive challenge and its token for site.
func makeVerifiedToken(t *testing.T, s *Store, id, siteID, sessionID string, created, tokenExpires time.Time, verifyAt time.Time) *domain.VerificationToken {
	t.Helper()
	ctx := context.Background()
	ch := challengeFixture("chl_"+id, siteID, sessionID, domain.ProviderPassive, created)
	ch.ExpiresAt = created.Add(10 * time.Minute)
	mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge")
	tok := tokenFixture("tok_"+id, ch.ID, siteID, sessionID, created)
	if !tokenExpires.IsZero() {
		tok.ExpiresAt = tokenExpires
	}
	mustNoErr(t, s.CompletePassiveChallenge(ctx, ch, tok, verifyAt), "CompletePassiveChallenge")
	return tok
}

func TestConsumeTokenStatuses(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSiteFixture(t, s, "site_b", "Beta")
	createSessionFixture(t, s, "ses_a", "site_a", base)
	createSessionFixture(t, s, "ses_b", "site_b", base)

	// Success then already used.
	tok := makeVerifiedToken(t, s, "ok", "site_a", "ses_a", base, base.Add(2*time.Minute), base.Add(time.Second))
	res, err := s.ConsumeToken(ctx, tok.TokenHash, "site_a", base.Add(5*time.Second), "ip1")
	mustNoErr(t, err, "ConsumeToken")
	if res.Status != storage.ConsumeOK || res.Token == nil || res.Token.ID != tok.ID || res.Token.Provider != domain.ProviderPassive {
		t.Fatalf("first consume: %+v", res)
	}
	if res.Token.ConsumedAt == nil || !res.Token.ConsumedAt.Equal(base.Add(5*time.Second)) {
		t.Fatalf("consumed_at not set: %+v", res.Token)
	}
	res, err = s.ConsumeToken(ctx, tok.TokenHash, "site_a", base.Add(6*time.Second), "ip2")
	mustNoErr(t, err, "second consume")
	if res.Status != storage.ConsumeAlreadyUsed || res.Token == nil || res.Token.ID != tok.ID {
		t.Fatalf("second consume: %+v", res)
	}

	// Expired token.
	expTok := makeVerifiedToken(t, s, "exp", "site_a", "ses_a", base, base.Add(2*time.Minute), base.Add(time.Second))
	res, err = s.ConsumeToken(ctx, expTok.TokenHash, "site_a", base.Add(2*time.Minute), "")
	mustNoErr(t, err, "expired consume")
	if res.Status != storage.ConsumeExpired || res.Token == nil || res.Token.ID != expTok.ID || res.Token.ConsumedAt != nil {
		t.Fatalf("expired consume: %+v", res)
	}
	// At exactly expires_at it is expired (expires_at > now fails); 1ms before succeeds.
	res, err = s.ConsumeToken(ctx, expTok.TokenHash, "site_a", base.Add(2*time.Minute-time.Millisecond), "")
	mustNoErr(t, err, "pre-expiry consume")
	if res.Status != storage.ConsumeOK || res.Token == nil {
		t.Fatalf("pre-expiry consume: %+v", res)
	}

	// Wrong site does not consume; correct site afterwards succeeds.
	wsTok := makeVerifiedToken(t, s, "ws", "site_a", "ses_a", base, base.Add(2*time.Minute), base.Add(time.Second))
	res, err = s.ConsumeToken(ctx, wsTok.TokenHash, "site_b", base.Add(3*time.Second), "")
	mustNoErr(t, err, "wrong site consume")
	if res.Status != storage.ConsumeWrongSite || res.Token == nil || res.Token.ID != wsTok.ID || res.Token.SiteID != "site_a" || res.Token.ConsumedAt != nil {
		t.Fatalf("wrong site consume: %+v", res)
	}
	res, err = s.ConsumeToken(ctx, wsTok.TokenHash, "site_a", base.Add(4*time.Second), "")
	mustNoErr(t, err, "correct site after wrong site")
	if res.Status != storage.ConsumeOK || res.Token == nil {
		t.Fatalf("correct site after wrong site: %+v", res)
	}

	// Unknown token.
	res, err = s.ConsumeToken(ctx, "thash_unknown", "site_a", base.Add(4*time.Second), "")
	mustNoErr(t, err, "unknown consume")
	if res.Status != storage.ConsumeNotFound || res.Token != nil {
		t.Fatalf("unknown consume: %+v", res)
	}
}

func TestConsumeTokenConcurrent(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSessionFixture(t, s, "ses_a", "site_a", base)
	tok := makeVerifiedToken(t, s, "race", "site_a", "ses_a", base, base.Add(2*time.Minute), base.Add(time.Second))

	const n = 50
	start := make(chan struct{})
	var wg sync.WaitGroup
	var okCount, usedCount, otherCount atomic.Int32
	errCh := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			res, err := s.ConsumeToken(ctx, tok.TokenHash, "site_a", base.Add(5*time.Second), "ip")
			if err != nil {
				errCh <- err
				return
			}
			switch res.Status {
			case storage.ConsumeOK:
				okCount.Add(1)
			case storage.ConsumeAlreadyUsed:
				usedCount.Add(1)
			default:
				otherCount.Add(1)
			}
			if res.Token == nil {
				errCh <- errNilToken
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("concurrent consume error: %v", err)
		}
	}
	if okCount.Load() != 1 || usedCount.Load() != n-1 || otherCount.Load() != 0 {
		t.Fatalf("ok=%d used=%d other=%d, want 1/%d/0", okCount.Load(), usedCount.Load(), otherCount.Load(), n-1)
	}
}

var errNilToken = errString("token nil on consume result")

type errString string

func (e errString) Error() string { return string(e) }
