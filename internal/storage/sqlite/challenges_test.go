package sqlite

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

func TestChallengeLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSessionFixture(t, s, "ses_a", "site_a", base)

	ch := challengeFixture("chl_1", "site_a", "ses_a", domain.ProviderArithmetic, base)
	mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge")

	got, err := s.GetChallenge(ctx, ch.ID)
	mustNoErr(t, err, "GetChallenge")
	if got.State != domain.StateCreated || got.Provider != domain.ProviderArithmetic || got.SessionID != "ses_a" ||
		got.SiteID != "site_a" || got.MaxAttempts != 3 || got.Attempts != 0 || got.Action != "signup" ||
		got.Hostname != "app.example.com" || string(got.Payload) != `{"answer":"1"}` ||
		string(got.PublicPayload) != `{"q":"?"}` || !got.CreatedAt.Equal(base) || !got.ExpiresAt.Equal(base.Add(2*time.Minute)) ||
		!got.UpdatedAt.Equal(base) || got.IssuedAt != nil || got.VerifiedAt != nil || got.VerifyStartedAt != nil || got.VerifyMS != nil {
		t.Fatalf("unexpected stored challenge: %+v", got)
	}
	if _, err := s.GetChallenge(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetChallenge missing err=%v", err)
	}

	t1 := base.Add(10 * time.Second)
	mustNoErr(t, s.MarkChallengeIssued(ctx, ch.ID, t1), "MarkChallengeIssued")
	got, _ = s.GetChallenge(ctx, ch.ID)
	if got.State != domain.StateIssued || got.IssuedAt == nil || !got.IssuedAt.Equal(t1) || !got.UpdatedAt.Equal(t1) {
		t.Fatalf("after issue: %+v", got)
	}
	if err := s.MarkChallengeIssued(ctx, ch.ID, t1); err == nil {
		t.Fatal("MarkChallengeIssued twice should fail")
	}
	if err := s.MarkChallengeIssued(ctx, "missing", t1); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("MarkChallengeIssued missing err=%v", err)
	}
	sess, _ := s.GetSessionByTokenHash(ctx, "hash_ses_a")
	if sess.ChallengeCount != 1 || !sess.LastSeenAt.Equal(t1) {
		t.Fatalf("session after issue: %+v", sess)
	}

	t2 := base.Add(15 * time.Second)
	ok, err := s.BeginChallengeVerify(ctx, ch.ID, t2)
	mustNoErr(t, err, "BeginChallengeVerify")
	if !ok {
		t.Fatal("BeginChallengeVerify returned false")
	}
	got, _ = s.GetChallenge(ctx, ch.ID)
	if got.State != domain.StateVerifying || got.Attempts != 1 || got.VerifyStartedAt == nil || !got.VerifyStartedAt.Equal(t2) {
		t.Fatalf("after begin: %+v", got)
	}
	if ok, err := s.BeginChallengeVerify(ctx, ch.ID, t2); err != nil || ok {
		t.Fatalf("Begin while VERIFYING: ok=%v err=%v", ok, err)
	}

	t3 := base.Add(20 * time.Second)
	mustNoErr(t, s.FailChallengeVerify(ctx, ch.ID, t3, false), "FailChallengeVerify")
	got, _ = s.GetChallenge(ctx, ch.ID)
	if got.State != domain.StateFailed || !got.UpdatedAt.Equal(t3) {
		t.Fatalf("after fail: %+v", got)
	}
	sess, _ = s.GetSessionByTokenHash(ctx, "hash_ses_a")
	if sess.FailedCount != 1 || !sess.LastSeenAt.Equal(t3) {
		t.Fatalf("session after fail: %+v", sess)
	}
	if err := s.FailChallengeVerify(ctx, ch.ID, t3, false); err == nil {
		t.Fatal("FailChallengeVerify on FAILED should error")
	}
	if ok, _ := s.ExpireChallengeIfOpen(ctx, ch.ID, base.Add(time.Minute)); ok {
		t.Fatal("ExpireChallengeIfOpen should not expire before expires_at")
	}

	t4 := base.Add(25 * time.Second)
	ok, err = s.BeginChallengeVerify(ctx, ch.ID, t4)
	mustNoErr(t, err, "BeginChallengeVerify retry")
	if !ok {
		t.Fatal("retry BeginChallengeVerify returned false")
	}
	got, _ = s.GetChallenge(ctx, ch.ID)
	if got.Attempts != 2 || got.State != domain.StateVerifying {
		t.Fatalf("after retry begin: %+v", got)
	}

	// Completion with changed risk fields.
	got.RiskScore = 55
	got.RiskBand = domain.BandChallenge
	tok := tokenFixture("tok_1", ch.ID, "site_a", "ses_a", t4)
	t5 := base.Add(26 * time.Second)
	mustNoErr(t, s.CompleteChallengeVerify(ctx, got, tok, t5, 42), "CompleteChallengeVerify")
	got, _ = s.GetChallenge(ctx, ch.ID)
	if got.State != domain.StateVerified || got.VerifiedAt == nil || !got.VerifiedAt.Equal(t5) ||
		got.VerifyMS == nil || *got.VerifyMS != 42 || got.RiskScore != 55 || got.RiskBand != domain.BandChallenge ||
		!got.UpdatedAt.Equal(t5) {
		t.Fatalf("after complete: %+v", got)
	}
	sess, _ = s.GetSessionByTokenHash(ctx, "hash_ses_a")
	if sess.VerifiedCount != 1 {
		t.Fatalf("session verified_count=%d", sess.VerifiedCount)
	}
	// Verify token row and provider join via ConsumeToken.
	res, err := s.ConsumeToken(ctx, tok.TokenHash, "site_a", t5.Add(time.Second), "iphash")
	mustNoErr(t, err, "ConsumeToken")
	if res.Status != storage.ConsumeOK || res.Token == nil || res.Token.ID != "tok_1" || res.Token.Provider != domain.ProviderArithmetic ||
		res.Token.ChallengeID != ch.ID || res.Token.ConsumedAt == nil || res.Token.Action != "signup" || res.Token.Hostname != "app.example.com" {
		t.Fatalf("consumed token: %+v", res)
	}

	// Second complete fails and inserts nothing.
	tok2 := tokenFixture("tok_2", ch.ID, "site_a", "ses_a", t5)
	if err := s.CompleteChallengeVerify(ctx, got, tok2, t5, 43); err == nil {
		t.Fatal("CompleteChallengeVerify twice should error")
	}
	var tokCount int
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM verification_tokens WHERE challenge_id = ?", ch.ID).Scan(&tokCount)
	if tokCount != 1 {
		t.Fatalf("token rows=%d, want 1", tokCount)
	}

	// Token validation errors.
	bad := *tok2
	bad.ID = ""
	if err := s.CompleteChallengeVerify(ctx, got, &bad, t5, 1); err == nil {
		t.Fatal("expected error for empty token ID")
	}
	// Complete on missing challenge -> ErrNotFound.
	ghost := challengeFixture("chl_ghost", "site_a", "ses_a", domain.ProviderPoW, base)
	if err := s.CompleteChallengeVerify(ctx, ghost, tok2, t5, 1); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("complete missing err=%v", err)
	}
}

func TestChallengeAttemptsExpiryAndExhaustion(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSessionFixture(t, s, "ses_a", "site_a", base)

	// Exhaustion after max attempts.
	ch := challengeFixture("chl_ex", "site_a", "ses_a", domain.ProviderImage, base)
	ch.MaxAttempts = 2
	mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge")
	mustNoErr(t, s.MarkChallengeIssued(ctx, ch.ID, base.Add(time.Second)), "MarkChallengeIssued")
	ok, err := s.BeginChallengeVerify(ctx, ch.ID, base.Add(2*time.Second))
	mustNoErr(t, err, "begin 1")
	if !ok {
		t.Fatal("begin 1 false")
	}
	mustNoErr(t, s.FailChallengeVerify(ctx, ch.ID, base.Add(3*time.Second), false), "fail 1")
	ok, err = s.BeginChallengeVerify(ctx, ch.ID, base.Add(4*time.Second))
	mustNoErr(t, err, "begin 2")
	if !ok {
		t.Fatal("begin 2 false")
	}
	mustNoErr(t, s.FailChallengeVerify(ctx, ch.ID, base.Add(5*time.Second), true), "fail 2 exhausted")
	got, _ := s.GetChallenge(ctx, ch.ID)
	if got.State != domain.StateExhausted || got.Attempts != 2 {
		t.Fatalf("after exhaustion: %+v", got)
	}
	// Exhausted is terminal for verify.
	if ok, err := s.BeginChallengeVerify(ctx, ch.ID, base.Add(6*time.Second)); err != nil || ok {
		t.Fatalf("begin on exhausted: ok=%v err=%v", ok, err)
	}
	// Fail on non-VERIFYING state errors.
	if err := s.FailChallengeVerify(ctx, ch.ID, base.Add(6*time.Second), false); err == nil {
		t.Fatal("fail on exhausted should error")
	}
	if err := s.FailChallengeVerify(ctx, "missing", base.Add(6*time.Second), false); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("fail missing err=%v", err)
	}
	// Expiry on EXHAUSTED does nothing.
	if ok, _ := s.ExpireChallenge(ctx, ch.ID, base.Add(10*time.Minute)); ok {
		t.Fatal("ExpireChallenge on EXHAUSTED should be false")
	}

	// Max attempts without failing first: max_attempts=1, attempts already 1.
	ch2 := challengeFixture("chl_max", "site_a", "ses_a", domain.ProviderPoW, base)
	ch2.MaxAttempts = 1
	ch2.Attempts = 1
	ch2.State = domain.StateIssued
	mustNoErr(t, s.CreateChallenge(ctx, ch2), "CreateChallenge ch2")
	if ok, err := s.BeginChallengeVerify(ctx, ch2.ID, base.Add(time.Second)); err != nil || ok {
		t.Fatalf("begin at max attempts: ok=%v err=%v", ok, err)
	}

	// Expired challenges cannot begin verify.
	ch3 := challengeFixture("chl_exp", "site_a", "ses_a", domain.ProviderText, base)
	mustNoErr(t, s.CreateChallenge(ctx, ch3), "CreateChallenge ch3")
	mustNoErr(t, s.MarkChallengeIssued(ctx, ch3.ID, base.Add(time.Second)), "MarkChallengeIssued ch3")
	// expires_at = base+2m; at exactly expiry must fail.
	if ok, err := s.BeginChallengeVerify(ctx, ch3.ID, base.Add(2*time.Minute)); err != nil || ok {
		t.Fatalf("begin at expiry: ok=%v err=%v", ok, err)
	}
	// ExpireChallengeIfOpen at expiry: expires_at <= now → true.
	ok, err = s.ExpireChallengeIfOpen(ctx, ch3.ID, base.Add(2*time.Minute))
	mustNoErr(t, err, "ExpireChallengeIfOpen")
	if !ok {
		t.Fatal("ExpireChallengeIfOpen at expiry returned false")
	}
	got3, _ := s.GetChallenge(ctx, ch3.ID)
	if got3.State != domain.StateExpired {
		t.Fatalf("state=%s, want EXPIRED", got3.State)
	}
	if ok, _ := s.ExpireChallengeIfOpen(ctx, ch3.ID, base.Add(3*time.Minute)); ok {
		t.Fatal("ExpireChallengeIfOpen on EXPIRED should be false")
	}

	// ExpireChallenge is unconditional for open states.
	ch4 := challengeFixture("chl_exp2", "site_a", "ses_a", domain.ProviderText, base)
	ch4.State = domain.StateFailed
	mustNoErr(t, s.CreateChallenge(ctx, ch4), "CreateChallenge ch4")
	ok, err = s.ExpireChallenge(ctx, ch4.ID, base.Add(10*time.Second))
	mustNoErr(t, err, "ExpireChallenge")
	if !ok {
		t.Fatal("ExpireChallenge returned false")
	}
	got4, _ := s.GetChallenge(ctx, ch4.ID)
	if got4.State != domain.StateExpired || !got4.UpdatedAt.Equal(base.Add(10*time.Second)) {
		t.Fatalf("after ExpireChallenge: %+v", got4)
	}
	// Expired cannot begin verify.
	if ok, _ := s.BeginChallengeVerify(ctx, ch4.ID, base.Add(11*time.Second)); ok {
		t.Fatal("begin on expired should be false")
	}
}

func TestPassiveChallenge(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSessionFixture(t, s, "ses_a", "site_a", base)

	ch := challengeFixture("chl_p", "site_a", "ses_a", domain.ProviderPassive, base)
	mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge")
	tok := tokenFixture("tok_p", ch.ID, "site_a", "ses_a", base)
	now := base.Add(5 * time.Second)
	mustNoErr(t, s.CompletePassiveChallenge(ctx, ch, tok, now), "CompletePassiveChallenge")

	got, _ := s.GetChallenge(ctx, ch.ID)
	if got.State != domain.StateVerified || got.IssuedAt == nil || !got.IssuedAt.Equal(now) ||
		got.VerifiedAt == nil || !got.VerifiedAt.Equal(now) || got.VerifyMS != nil || !got.UpdatedAt.Equal(now) {
		t.Fatalf("after passive completion: %+v", got)
	}
	sess, _ := s.GetSessionByTokenHash(ctx, "hash_ses_a")
	if sess.VerifiedCount != 1 || sess.ChallengeCount != 1 || !sess.LastSeenAt.Equal(now) {
		t.Fatalf("session after passive: %+v", sess)
	}
	res, err := s.ConsumeToken(ctx, tok.TokenHash, "site_a", now.Add(time.Second), "")
	mustNoErr(t, err, "ConsumeToken")
	if res.Status != storage.ConsumeOK || res.Token == nil || res.Token.Provider != domain.ProviderPassive {
		t.Fatalf("token: %+v", res)
	}
	// Second call fails.
	tok2 := tokenFixture("tok_p2", ch.ID, "site_a", "ses_a", base)
	if err := s.CompletePassiveChallenge(ctx, ch, tok2, now); err == nil {
		t.Fatal("second CompletePassiveChallenge should fail")
	}
	sess, _ = s.GetSessionByTokenHash(ctx, "hash_ses_a")
	if sess.VerifiedCount != 1 || sess.ChallengeCount != 1 {
		t.Fatalf("counters changed on failed passive completion: %+v", sess)
	}

	// Expired challenge fails, and token is not inserted.
	ch2 := challengeFixture("chl_p_exp", "site_a", "ses_a", domain.ProviderPassive, base)
	mustNoErr(t, s.CreateChallenge(ctx, ch2), "CreateChallenge ch2")
	tokExp := tokenFixture("tok_p_exp", ch2.ID, "site_a", "ses_a", base)
	if err := s.CompletePassiveChallenge(ctx, ch2, tokExp, ch2.ExpiresAt); err == nil {
		t.Fatal("passive completion at expiry should fail")
	}
	var n int
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM verification_tokens WHERE id = ?", tokExp.ID).Scan(&n)
	if n != 0 {
		t.Fatalf("token inserted on failed passive completion")
	}

	// Wrong state fails.
	ch3 := challengeFixture("chl_p_iss", "site_a", "ses_a", domain.ProviderPassive, base)
	ch3.State = domain.StateIssued
	mustNoErr(t, s.CreateChallenge(ctx, ch3), "CreateChallenge ch3")
	tok3 := tokenFixture("tok_p_iss", ch3.ID, "site_a", "ses_a", base)
	if err := s.CompletePassiveChallenge(ctx, ch3, tok3, base); err == nil {
		t.Fatal("passive completion from ISSUED should fail")
	}
}

func TestConcurrentBeginChallengeVerify(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSessionFixture(t, s, "ses_a", "site_a", base)

	ch := challengeFixture("chl_race", "site_a", "ses_a", domain.ProviderPoW, base)
	ch.MaxAttempts = 5
	mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge")
	mustNoErr(t, s.MarkChallengeIssued(ctx, ch.ID, base), "MarkChallengeIssued")

	const n = 20
	start := make(chan struct{})
	var wg sync.WaitGroup
	var winners atomic.Int32
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, err := s.BeginChallengeVerify(ctx, ch.ID, base.Add(time.Second))
			if err != nil {
				errs <- err
				return
			}
			if ok {
				winners.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("BeginChallengeVerify error: %v", err)
	}
	if winners.Load() != 1 {
		t.Fatalf("winners=%d, want 1", winners.Load())
	}
	got, _ := s.GetChallenge(ctx, ch.ID)
	if got.Attempts != 1 || got.State != domain.StateVerifying {
		t.Fatalf("after race: attempts=%d state=%s", got.Attempts, got.State)
	}
}

func TestConcurrentCompleteChallengeVerify(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSessionFixture(t, s, "ses_a", "site_a", base)

	ch := challengeFixture("chl_race2", "site_a", "ses_a", domain.ProviderPoW, base)
	mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge")
	mustNoErr(t, s.MarkChallengeIssued(ctx, ch.ID, base), "MarkChallengeIssued")
	ok, err := s.BeginChallengeVerify(ctx, ch.ID, base.Add(time.Second))
	mustNoErr(t, err, "BeginChallengeVerify")
	if !ok {
		t.Fatal("begin failed")
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	var wins atomic.Int32
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok := tokenFixture("tok_race_"+string(rune('a'+i)), ch.ID, "site_a", "ses_a", base)
			<-start
			err := s.CompleteChallengeVerify(ctx, ch, tok, base.Add(2*time.Second), 10+i)
			if err == nil {
				wins.Add(1)
			} else {
				errs <- err
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	if wins.Load() != 1 {
		t.Fatalf("complete winners=%d, want 1", wins.Load())
	}
	var tokenCount int
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM verification_tokens WHERE challenge_id = ?", ch.ID).Scan(&tokenCount)
	if tokenCount != 1 {
		t.Fatalf("token rows=%d, want 1", tokenCount)
	}
	sess, _ := s.GetSessionByTokenHash(ctx, "hash_ses_a")
	if sess.VerifiedCount != 1 {
		t.Fatalf("verified_count=%d, want 1 (errors: %v)", sess.VerifiedCount, len(errs))
	}
}
