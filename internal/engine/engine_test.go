package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/storage/sqlite"
	"github.com/vaproh/verity/internal/token"
)

// stubProvider is a deterministic provider used to test the orchestrator.
type stubProvider struct {
	typ         string
	maxAttempts int
	delay       time.Duration
	mu          sync.Mutex
	creates     []providers.CreateInput
}

func (s *stubProvider) Type() string { return s.typ }

func (s *stubProvider) Create(_ context.Context, in providers.CreateInput) (*providers.CreateResult, error) {
	s.mu.Lock()
	s.creates = append(s.creates, in)
	s.mu.Unlock()
	attempts := s.maxAttempts
	if attempts == 0 {
		attempts = 3
	}
	return &providers.CreateResult{
		Public:      map[string]any{"stub": s.typ, "issued_session": in.SessionID},
		Secret:      map[string]any{"answer": "42"},
		MaxAttempts: attempts,
		Difficulty:  1,
	}, nil
}

func (s *stubProvider) Verify(_ context.Context, in providers.VerifyInput) (providers.VerifyResult, error) {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	var str string
	if err := json.Unmarshal(in.Answer, &str); err == nil {
		if str == "42" {
			return providers.VerifyResult{Correct: true, Reason: "ok"}, nil
		}
		return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
	}
	var num json.Number
	if err := json.Unmarshal(in.Answer, &num); err == nil {
		if num.String() == "42" {
			return providers.VerifyResult{Correct: true, Reason: "ok"}, nil
		}
		return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
	}
	return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
}

func (s *stubProvider) lastCreate() (providers.CreateInput, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.creates) == 0 {
		return providers.CreateInput{}, false
	}
	return s.creates[len(s.creates)-1], true
}

func (s *stubProvider) createCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.creates)
}

type testEnv struct {
	t     *testing.T
	cfg   *config.Config
	store *sqlite.Store
	eng   *Engine
	stubs map[string]*stubProvider
	clock time.Time
	ctx   context.Context
}

func newTestEnv(t *testing.T, tweaks ...func(*config.Config)) *testEnv {
	t.Helper()
	return newTestEnvWithCognitive(t, false, tweaks...)
}

func newTestEnvWithCognitive(t *testing.T, withCognitive bool, tweaks ...func(*config.Config)) *testEnv {
	t.Helper()
	cfg := config.Default()
	cfg.Env = "development"
	cfg.BaseURL = "https://captcha.test"
	cfg.Admin.Password = "test-password-123"
	cfg.DataDir = t.TempDir()
	for _, tw := range tweaks {
		tw(&cfg)
	}
	store, err := sqlite.Open(filepath.Join(t.TempDir(), "verity.db"), 4)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	reg := providers.NewRegistry()
	stubs := map[string]*stubProvider{}
	types := []string{domain.ProviderPoW, domain.ProviderArithmetic, domain.ProviderImage, domain.ProviderText, domain.ProviderAudio}
	if withCognitive {
		types = append(types, domain.ProviderCognitive)
	}
	for _, typ := range types {
		s := &stubProvider{typ: typ}
		stubs[typ] = s
		reg.MustRegister(s)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := New(context.Background(), &cfg, store, reg, nil, quiet)
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	t.Cleanup(eng.Close)
	env := &testEnv{t: t, cfg: &cfg, store: store, eng: eng, stubs: stubs, clock: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), ctx: context.Background()}
	eng.now = func() time.Time { return env.clock }
	return env
}

func TestMain(m *testing.M) {
	m.Run()
}

type siteFixture struct {
	site      *domain.Site
	cfg       domain.SiteConfig
	publicKey string
	secretKey string
}

func (e *testEnv) newSite(cfg domain.SiteConfig) siteFixture {
	e.t.Helper()
	now := e.clock
	kp, err := token.NewKeyPair()
	if err != nil {
		e.t.Fatal(err)
	}
	site := &domain.Site{ID: token.NewID(token.PrefixSite, 12), Name: "site-" + token.NewID("n", 6), CreatedAt: now, UpdatedAt: now}
	key := &domain.SiteKey{ID: kp.KeyID, SiteID: site.ID, PublicKey: kp.PublicKey, SecretHash: kp.SecretHash, CreatedAt: now}
	if err := e.store.CreateSite(e.ctx, site, &cfg, key); err != nil {
		e.t.Fatalf("create site: %v", err)
	}
	return siteFixture{site: site, cfg: cfg, publicKey: kp.PublicKey, secretKey: kp.SecretKey}
}

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func chromeHeaders() http.Header {
	h := http.Header{}
	h.Set("User-Agent", chromeUA)
	h.Set("Accept", "application/json")
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	h.Set("Sec-Fetch-Site", "cross-site")
	h.Set("Sec-Fetch-Mode", "cors")
	h.Set("Sec-Fetch-Dest", "empty")
	h.Set("Sec-CH-UA", `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`)
	h.Set("Sec-CH-UA-Mobile", "?0")
	h.Set("Sec-CH-UA-Platform", `"Windows"`)
	return h
}

func (e *testEnv) chromeRequest(f siteFixture) CreateRequest {
	return CreateRequest{
		SiteKey: f.publicKey, Action: "signup", Hostname: "app.example.com",
		Browser:     domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: true, InitMS: 12},
		Fingerprint: map[string]any{"v": 1, "platform": "Win32", "screen": "1920x1080@1", "trusted": 100, "ptr": 3, "key": 1, "elapsed": 1000},
		HTTP: HTTPMeta{
			UserAgent: chromeUA, Header: chromeHeaders(), IP: "203.0.113.10",
			Host: "captcha.test", Scheme: "https", Origin: "https://app.example.com",
		},
	}
}

func (e *testEnv) botRequest(f siteFixture) CreateRequest {
	h := http.Header{}
	h.Set("User-Agent", "python-requests/2.32.3")
	h.Set("Accept", "*/*")
	h.Set("Accept-Encoding", "identity")
	return CreateRequest{
		SiteKey: f.publicKey, Action: "signup", Hostname: "app.example.com",
		HTTP: HTTPMeta{UserAgent: "python-requests/2.32.3", Header: h, IP: "198.51.100.7", Host: "captcha.test", Scheme: "http"},
	}
}

// flush waits until the engine's background audit writer has persisted every
// queued entry, so tests can assert on audit rows deterministically.
func (e *testEnv) flush() {
	e.t.Helper()
	if err := e.eng.FlushAudits(context.Background()); err != nil {
		e.t.Fatalf("flush audits: %v", err)
	}
}

func code(err error) string {
	if e, ok := AsError(err); ok {
		return e.Code
	}
	if err != nil {
		return "non-engine:" + err.Error()
	}
	return ""
}

func (e *testEnv) create(req CreateRequest) (*CreateResponse, error) {
	return e.eng.CreateChallenge(e.ctx, req)
}

func (e *testEnv) verify(id, session string, answer any) (*VerifyResponse, error) {
	raw, _ := json.Marshal(answer)
	return e.eng.VerifyChallenge(e.ctx, VerifyRequest{ChallengeID: id, SessionToken: session, Answer: raw, IP: "198.51.100.7"})
}

func (e *testEnv) verifyWithIP(id, session string, answer any, ip string) (*VerifyResponse, error) {
	raw, _ := json.Marshal(answer)
	return e.eng.VerifyChallenge(e.ctx, VerifyRequest{ChallengeID: id, SessionToken: session, Answer: raw, IP: ip})
}

func (e *testEnv) siteverify(secret, response, ip string) (*SiteVerifyResult, error) {
	return e.eng.SiteVerify(e.ctx, SiteVerifyRequest{Secret: secret, Response: response, RemoteIP: ip})
}

func TestCreateChallenge_PassiveApprovalThenSiteVerify(t *testing.T) {
	env := newTestEnv(t)
	f := env.newSite(domain.DefaultSiteConfig())

	resp, err := env.create(env.chromeRequest(f))
	if err != nil {
		t.Fatalf("clean browser create failed: %v", err)
	}
	if resp.Status != "verified" || resp.Token == "" || resp.SessionToken == "" {
		t.Fatalf("expected passive approval with token and session, got %+v", resp)
	}
	if env.stubs[domain.ProviderPassive] != nil {
		t.Fatal("passive is not a registered provider")
	}
	for typ, s := range env.stubs {
		if s.createCount() != 0 {
			t.Fatalf("provider %s should not have been called for passive approval", typ)
		}
	}
	if resp.Report.Band != domain.BandPassive || resp.Report.Score >= 20 {
		t.Fatalf("expected passive band with low score, got %d/%s (%s)", resp.Report.Score, resp.Report.Band, resp.Report.Summary)
	}
	if got := resp.ExpiresAt.Sub(env.clock); got != 120*time.Second {
		t.Fatalf("token TTL should be 120s, got %s", got)
	}

	res, err := env.siteverify(f.secretKey, resp.Token, "198.51.100.1")
	if err != nil {
		t.Fatalf("siteverify error: %v", err)
	}
	if !res.Success || res.Action != "signup" || res.Hostname != "app.example.com" || res.SiteKey != f.publicKey {
		t.Fatalf("unexpected siteverify success payload: %+v", res)
	}
	if res.ChallengeType != domain.ProviderPassive || len(res.ErrorCodes) != 0 {
		t.Fatalf("unexpected siteverify metadata: %+v", res)
	}
	if !res.ChallengeTS.Equal(env.clock) {
		t.Fatalf("challenge_ts should be token creation time, got %v", res.ChallengeTS)
	}

	// Replay must fail.
	res2, _ := env.siteverify(f.secretKey, resp.Token, "198.51.100.1")
	if res2.Success || len(res2.ErrorCodes) != 1 || res2.ErrorCodes[0] != SiteVerifyTimeoutOrUsed {
		t.Fatalf("replay should return timeout-or-duplicate, got %+v", res2)
	}
	// The reuse was recorded for behavior analysis.
	reuse, _ := env.store.CountEventsSince(env.ctx, domain.ScopeTokenReuse, env.eng.HashIP("198.51.100.1"), "", env.clock.Add(-10*time.Minute))
	if reuse != 1 {
		t.Fatalf("expected 1 token reuse event, got %d", reuse)
	}
	// Audit trail contains the decision and the redemption.
	env.flush()
	logs, _ := env.store.ListAudit(env.ctx, f.site.ID, "risk.decision", 10)
	if len(logs) == 0 {
		t.Fatal("expected risk.decision audit entries")
	}
	decisions, _ := env.store.RiskDecisions(env.ctx, f.site.ID, 10)
	if len(decisions) != 1 || decisions[0].Action == "" || len(decisions[0].Signals) == 0 {
		t.Fatalf("expected a persisted risk decision with signals, got %+v", decisions)
	}
}

func TestCreateChallenge_MissingReportIsMonitorBand(t *testing.T) {
	env := newTestEnv(t)
	f := env.newSite(domain.DefaultSiteConfig())
	req := env.chromeRequest(f)
	req.Browser = domain.BrowserReport{} // no telemetry
	resp, err := env.create(req)
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if resp.Status != "challenge" || resp.Challenge == nil {
		t.Fatalf("expected a challenge without browser telemetry, got %+v", resp)
	}
	if resp.Challenge.Type != domain.ProviderPoW {
		t.Fatalf("monitor band should issue the silent pow challenge, got %q (score=%d band=%s)", resp.Challenge.Type, resp.Report.Score, resp.Report.Band)
	}
	if resp.Report.Band != domain.BandMonitor {
		t.Fatalf("expected monitor band, got %s score=%d (%s)", resp.Report.Band, resp.Report.Score, resp.Report.Summary)
	}
}

func TestCreateChallenge_BotGetsInteractiveChallenge(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f := env.newSite(cfg)

	resp, err := env.create(env.botRequest(f))
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if resp.Status != "challenge" || resp.Challenge == nil || resp.Challenge.Type != domain.ProviderArithmetic {
		t.Fatalf("expected arithmetic challenge, got %+v", resp)
	}
	if resp.Report.Band != domain.BandChallenge {
		t.Fatalf("expected challenge band, got %s (score %d: %s)", resp.Report.Band, resp.Report.Score, resp.Report.Summary)
	}
	ch := resp.Challenge
	if ch.MaxAttempts != 3 || ch.AttemptsLeft != 3 || ch.ExpiresAt != env.clock.Add(120*time.Second).Unix() || ch.ExpiresIn != 120 {
		t.Fatalf("unexpected challenge metadata: %+v", ch)
	}
	if len(ch.Payload) == 0 || string(ch.Payload) == "null" {
		t.Fatal("challenge payload missing")
	}
	if _, ok := env.stubs[domain.ProviderArithmetic].lastCreate(); !ok {
		t.Fatal("arithmetic provider Create was not called")
	}
	// Persisted challenge is ISSUED and its public payload carries no secret.
	row, err := env.store.GetChallenge(env.ctx, ch.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.State != domain.StateIssued || row.IssuedAt == nil || row.SessionID == "" {
		t.Fatalf("challenge not issued properly: %+v", row)
	}
	var pub map[string]any
	if err := json.Unmarshal(row.PublicPayload, &pub); err != nil {
		t.Fatal(err)
	}
	if _, leaked := pub["answer"]; leaked {
		t.Fatal("public payload must never contain the answer")
	}
	sess, err := env.store.GetSessionByTokenHash(env.ctx, token.Hash(resp.SessionToken))
	if err != nil {
		t.Fatal(err)
	}
	if sess.ChallengeCount != 1 {
		t.Fatalf("session challenge counter should be 1, got %d", sess.ChallengeCount)
	}
}

func TestVerify_WrongThenCorrectThenReplay(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f := env.newSite(cfg)
	created, err := env.create(env.botRequest(f))
	if err != nil {
		t.Fatal(err)
	}
	id := created.Challenge.ID

	// Wrong session is rejected before any attempt is consumed.
	if _, err := env.verify(id, "ses_wrong", "42"); code(err) != CodeSessionMismatch {
		t.Fatalf("expected session_mismatch, got %v", err)
	}
	raw, _ := json.Marshal("42")
	if _, err := env.eng.VerifyChallenge(env.ctx, VerifyRequest{ChallengeID: id, Answer: raw, IP: "198.51.100.7"}); code(err) != CodeSessionMismatch {
		t.Fatalf("missing session should be rejected, got %v", err)
	}
	row, _ := env.store.GetChallenge(env.ctx, id)
	if row.Attempts != 0 || row.State != domain.StateIssued {
		t.Fatalf("rejected session attempts must not consume attempts: %+v", row)
	}

	env.clock = env.clock.Add(2 * time.Second)
	wrong, err := env.verify(id, created.SessionToken, "7")
	if err != nil {
		t.Fatalf("wrong answer returned error: %v", err)
	}
	if wrong.Status != "failed" || wrong.AttemptsLeft != 2 {
		t.Fatalf("unexpected wrong-answer response: %+v", wrong)
	}
	row, _ = env.store.GetChallenge(env.ctx, id)
	if row.State != domain.StateFailed || row.Attempts != 1 {
		t.Fatalf("expected FAILED with 1 attempt, got %s/%d", row.State, row.Attempts)
	}

	env.clock = env.clock.Add(3 * time.Second)
	ok, err := env.verify(id, created.SessionToken, "42")
	if err != nil {
		t.Fatalf("correct answer failed: %v", err)
	}
	if ok.Status != "verified" || ok.Token == "" || ok.ExpiresAt.Sub(env.clock) != 120*time.Second {
		t.Fatalf("unexpected verified response: %+v", ok)
	}
	row, _ = env.store.GetChallenge(env.ctx, id)
	if row.State != domain.StateVerified || row.Attempts != 2 || row.VerifiedAt == nil || row.VerifyMS == nil {
		t.Fatalf("challenge not marked verified correctly: %+v", row)
	}
	if *row.VerifyMS != 0 {
		t.Fatalf("verify_ms should be ~0 with a frozen clock, got %d", *row.VerifyMS)
	}

	// The token is valid once.
	res, _ := env.siteverify(f.secretKey, ok.Token, "198.51.100.7")
	if !res.Success || res.ChallengeType != domain.ProviderArithmetic || res.Action != "signup" {
		t.Fatalf("token redemption failed: %+v", res)
	}
	// Verifying the solved challenge again is rejected and issues no new token.
	if _, err := env.verify(id, created.SessionToken, "42"); code(err) != CodeAlreadyVerified {
		t.Fatalf("expected already_verified, got %v", err)
	}
	// Count tokens via audit: exactly one challenge.verified event.
	env.flush()
	audits, _ := env.store.ListAudit(env.ctx, f.site.ID, "challenge.verified", 10)
	if len(audits) != 1 {
		t.Fatalf("expected exactly one verified token for the challenge, got %d", len(audits))
	}
}

func TestVerify_FastCompletionFlagged(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f := env.newSite(cfg)
	created, err := env.create(env.botRequest(f))
	if err != nil {
		t.Fatal(err)
	}
	// Solving without any time passing is implausibly fast for a human.
	res, err := env.verify(created.Challenge.ID, created.SessionToken, "42")
	if err != nil || res.Status != "verified" {
		t.Fatalf("verify failed: %+v %v", res, err)
	}
	row, _ := env.store.GetChallenge(env.ctx, created.Challenge.ID)
	fast, _ := env.store.CountEventsSince(env.ctx, domain.ScopeFastComplete, row.SessionID, "", env.clock.Add(-10*time.Minute))
	if fast != 1 {
		t.Fatalf("expected 1 fast-completion event, got %d", fast)
	}
	env.flush()
	audits, _ := env.store.ListAudit(env.ctx, f.site.ID, "challenge.verified", 5)
	if len(audits) != 1 || !strings.Contains(string(audits[0].Data), `"fast_completion":true`) {
		t.Fatalf("expected fast_completion flag in audit data, got %+v", audits)
	}
}

func TestVerify_ExhaustedAndUnknownChallenges(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f := env.newSite(cfg)
	created, err := env.create(env.botRequest(f))
	if err != nil {
		t.Fatal(err)
	}
	id := created.Challenge.ID

	// Unknown challenge -> 404 + endpoint abuse event.
	if _, err := env.verify("chl_doesnotexist_1234567890", created.SessionToken, "42"); code(err) != CodeChallengeNotFound {
		t.Fatalf("expected challenge_not_found, got %v", err)
	}
	if n, _ := env.store.CountEventsSince(env.ctx, domain.ScopeEndpointAbuse, env.eng.HashIP("198.51.100.7"), "", env.clock.Add(-time.Minute)); n != 1 {
		t.Fatalf("expected one endpoint abuse event, got %d", n)
	}

	for i, wantLeft := range []int{2, 1, 0} {
		env.clock = env.clock.Add(time.Second)
		res, err := env.verify(id, created.SessionToken, "wrong")
		if err != nil {
			t.Fatalf("attempt %d returned error: %v", i+1, err)
		}
		if res.Status != "failed" || res.AttemptsLeft != wantLeft {
			t.Fatalf("attempt %d: expected attempts_left=%d, got %+v", i+1, wantLeft, res)
		}
	}
	row, _ := env.store.GetChallenge(env.ctx, id)
	if row.State != domain.StateExhausted || row.Attempts != 3 {
		t.Fatalf("expected EXHAUSTED after 3 attempts, got %s/%d", row.State, row.Attempts)
	}
	// Even the right answer is refused once exhausted.
	if _, err := env.verify(id, created.SessionToken, "42"); code(err) != CodeChallengeExhausted {
		t.Fatalf("expected challenge_exhausted, got %v", err)
	}
}

func TestVerify_Expired(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f := env.newSite(cfg)
	created, _ := env.create(env.botRequest(f))

	env.clock = env.clock.Add(121 * time.Second)
	if _, err := env.verify(created.Challenge.ID, created.SessionToken, "42"); code(err) != CodeChallengeExpired {
		t.Fatalf("expected challenge_expired, got %v", err)
	}
	row, _ := env.store.GetChallenge(env.ctx, created.Challenge.ID)
	if row.State != domain.StateExpired {
		t.Fatalf("challenge should be EXPIRED, got %s", row.State)
	}
	// Expired tokens are rejected.
	env2 := newTestEnv(t)
	f2 := env2.newSite(domain.DefaultSiteConfig())
	resp, err := env2.create(env2.chromeRequest(f2))
	if err != nil {
		t.Fatal(err)
	}
	env2.clock = env2.clock.Add(121 * time.Second)
	res, _ := env2.siteverify(f2.secretKey, resp.Token, "198.51.100.1")
	if res.Success || len(res.ErrorCodes) != 1 || res.ErrorCodes[0] != SiteVerifyTimeoutOrUsed {
		t.Fatalf("expired token should fail with timeout-or-duplicate, got %+v", res)
	}
}

func TestVerify_ConcurrentOnlyOneProceeds(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	cfg.Risk.Thresholds = domain.RiskThresholds{PassiveApprove: 1, Monitor: 2, Challenge: 3, Strong: 4}
	// Keep this scenario in the challenge band: configure generous thresholds.
	cfg.Risk.Thresholds = domain.RiskThresholds{PassiveApprove: 20, Monitor: 40, Challenge: 70, Strong: 99}
	f := env.newSite(cfg)
	// Ensure the request lands in the interactive band by disabling browser
	// telemetry is not enough (monitor); use a UA/header that scores there.
	req := env.botRequest(f)
	created, err := env.create(req)
	if err != nil {
		t.Fatal(err)
	}
	if created.Status != "challenge" {
		t.Fatalf("expected challenge, got %+v", created)
	}
	env.stubs[created.Challenge.Type].delay = 40 * time.Millisecond

	const n = 12
	var wg sync.WaitGroup
	results := make([]*VerifyResponse, n)
	errs := make([]error, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = env.verify(created.Challenge.ID, created.SessionToken, "42")
		}(i)
	}
	close(start)
	wg.Wait()

	success := 0
	for i := 0; i < n; i++ {
		if errs[i] == nil && results[i] != nil && results[i].Status == "verified" {
			success++
			continue
		}
		if errs[i] == nil {
			t.Errorf("goroutine %d: nil error but not verified: %+v", i, results[i])
			continue
		}
		c := code(errs[i])
		if c != CodeVerificationBusy && c != CodeAlreadyVerified {
			t.Errorf("goroutine %d: unexpected error %v", i, errs[i])
		}
	}
	if success != 1 {
		t.Fatalf("exactly one concurrent verification must succeed, got %d", success)
	}
	env.flush()
	audits, _ := env.store.ListAudit(env.ctx, f.site.ID, "challenge.verified", 10)
	if len(audits) != 1 {
		t.Fatalf("expected one verified token, got %d audit entries", len(audits))
	}
}

func TestSiteVerify_ErrorCodesAndSiteBinding(t *testing.T) {
	env := newTestEnv(t)
	f := env.newSite(domain.DefaultSiteConfig())
	g := env.newSite(domain.DefaultSiteConfig())

	check := func(res *SiteVerifyResult, want string) {
		t.Helper()
		if res.Success {
			t.Fatalf("expected failure with %q, got success", want)
		}
		if len(res.ErrorCodes) != 1 || res.ErrorCodes[0] != want {
			t.Fatalf("expected error code %q, got %v", want, res.ErrorCodes)
		}
	}
	res, err := env.siteverify("", "vfy_x", "198.51.100.1")
	if err != nil {
		t.Fatal(err)
	}
	check(res, SiteVerifyMissingSecret)
	res, _ = env.siteverify("vsk_not-a-real-secret", "vfy_x", "198.51.100.1")
	check(res, SiteVerifyInvalidSecret)
	res, _ = env.siteverify(f.secretKey, "", "198.51.100.1")
	check(res, SiteVerifyMissingResponse)
	res, _ = env.siteverify(f.secretKey, "vfy_not-a-real-token", "198.51.100.1")
	check(res, SiteVerifyInvalidResponse)

	created, err := env.create(env.chromeRequest(f))
	if err != nil {
		t.Fatal(err)
	}
	// Another site's secret must not consume site f's token.
	res, _ = env.siteverify(g.secretKey, created.Token, "198.51.100.1")
	check(res, SiteVerifyInvalidResponse)
	// The token is still intact for the rightful site.
	res, _ = env.siteverify(f.secretKey, created.Token, "198.51.100.1")
	if !res.Success {
		t.Fatalf("token should still redeem after a wrong-site attempt: %+v", res)
	}
}

func TestSiteVerify_ConcurrentSingleUse(t *testing.T) {
	env := newTestEnv(t)
	f := env.newSite(domain.DefaultSiteConfig())
	created, err := env.create(env.chromeRequest(f))
	if err != nil {
		t.Fatal(err)
	}
	const n = 40
	var wg sync.WaitGroup
	oks := make([]bool, n)
	codes := make([][]string, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			res, err := env.siteverify(f.secretKey, created.Token, "198.51.100.1")
			if err == nil {
				oks[i] = res.Success
				codes[i] = res.ErrorCodes
			}
		}(i)
	}
	close(start)
	wg.Wait()
	success := 0
	for i := 0; i < n; i++ {
		if oks[i] {
			success++
		} else if len(codes[i]) != 1 || codes[i][0] != SiteVerifyTimeoutOrUsed {
			t.Errorf("loser %d returned unexpected codes %v", i, codes[i])
		}
	}
	if success != 1 {
		t.Fatalf("exactly one concurrent redemption must succeed, got %d", success)
	}
}

func TestOriginAndHostnameEnforcement(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Origins = []string{"https://good.example"}
	f := env.newSite(cfg)

	req := env.chromeRequest(f)
	req.HTTP.Origin = "https://evil.example"
	if _, err := env.create(req); code(err) != CodeOriginNotAllowed {
		t.Fatalf("disallowed origin should be rejected, got %v", err)
	}
	req.HTTP.Origin = "https://good.example"
	resp, err := env.create(req)
	if err != nil {
		t.Fatalf("allowed origin rejected: %v", err)
	}
	if resp.Status != "verified" {
		t.Fatalf("expected passive verification, got %s", resp.Status)
	}
	// Non-browser callers without an Origin header are unaffected by origins.
	req.HTTP.Origin = ""
	if _, err := env.create(req); err != nil {
		t.Fatalf("request without Origin should pass origins allowlist: %v", err)
	}

	// Hostnames allowlist applies when configured.
	cfg2 := domain.DefaultSiteConfig()
	cfg2.Hostnames = []string{"app.example.com"}
	f2 := env.newSite(cfg2)
	req2 := env.chromeRequest(f2)
	req2.HTTP.Origin = ""
	req2.Hostname = "other.example.com"
	req2.HTTP.Host = "other.example.com"
	if _, err := env.create(req2); code(err) != CodeOriginNotAllowed {
		t.Fatalf("disallowed hostname should be rejected, got %v", err)
	}
	req2.Hostname = "app.example.com"
	req2.HTTP.Host = "app.example.com"
	if _, err := env.create(req2); err != nil {
		t.Fatalf("allowed hostname rejected: %v", err)
	}
}

func TestRateLimits(t *testing.T) {
	env := newTestEnv(t, func(c *config.Config) {
		c.Limits.ChallengePerMinuteIP = 2
		c.Limits.VerifyPerMinuteIP = 2
		c.Limits.VerifyPerMinuteSession = 2
	})
	f := env.newSite(domain.DefaultSiteConfig())
	req := env.chromeRequest(f)
	for i := 0; i < 2; i++ {
		if _, err := env.create(req); err != nil {
			t.Fatalf("request %d should pass: %v", i+1, err)
		}
	}
	_, err := env.create(req)
	if code(err) != CodeRateLimited {
		t.Fatalf("third request should be rate limited, got %v", err)
	}
	e, _ := AsError(err)
	if e.Status != http.StatusTooManyRequests || e.RetryAfter < 1 || e.RetryAfter > 60 {
		t.Fatalf("unexpected rate limit error: %+v", e)
	}
	// Another IP is unaffected.
	req.HTTP.IP = "203.0.113.99"
	if _, err := env.create(req); err != nil {
		t.Fatalf("other IP should not be limited: %v", err)
	}
	if n, _ := env.store.CountEventsSince(env.ctx, domain.ScopeChallenge, env.eng.HashIP("203.0.113.10"), f.site.ID, env.clock.Add(-time.Minute)); n != 1 {
		t.Fatalf("expected one recorded rate-limit event, got %d", n)
	}

	// Verify limits.
	env2 := newTestEnv(t, func(c *config.Config) {
		c.Limits.VerifyPerMinuteIP = 2
		c.Limits.VerifyPerMinuteSession = 2
	})
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f2 := env2.newSite(cfg)
	created, err := env2.create(env2.botRequest(f2))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := env2.verify(created.Challenge.ID, created.SessionToken, "wrong"); err != nil {
			t.Fatalf("verify %d should be allowed: %v", i+1, err)
		}
	}
	if _, err := env2.verify(created.Challenge.ID, created.SessionToken, "42"); code(err) != CodeRateLimited {
		t.Fatalf("third verify should be rate limited, got %v", err)
	}
}

func TestBandToProviderSelection(t *testing.T) {
	t.Run("passive disabled falls back to silent PoW", func(t *testing.T) {
		env := newTestEnv(t)
		cfg := domain.DefaultSiteConfig()
		cfg.Challenge.PassiveApproval = false
		f := env.newSite(cfg)
		resp, err := env.create(env.chromeRequest(f))
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != "challenge" || resp.Challenge.Type != domain.ProviderPoW {
			t.Fatalf("expected PoW challenge when passive approval is disabled, got %+v", resp)
		}
		if resp.Report.Band != domain.BandPassive {
			t.Fatalf("risk band should still be passive, got %s", resp.Report.Band)
		}
	})

	t.Run("strong band uses strong order and strength", func(t *testing.T) {
		env := newTestEnv(t)
		cfg := domain.DefaultSiteConfig()
		cfg.Risk.Thresholds = domain.RiskThresholds{PassiveApprove: 1, Monitor: 2, Challenge: 8, Strong: 90}
		cfg.Challenge.StrongOrder = []string{domain.ProviderImage}
		f := env.newSite(cfg)
		resp, err := env.create(env.chromeRequest(f)) // score 8 -> strong
		if err != nil {
			t.Fatal(err)
		}
		if resp.Report.Band != domain.BandStrong {
			t.Fatalf("expected strong band, got %s (score %d: %s)", resp.Report.Band, resp.Report.Score, resp.Report.Summary)
		}
		if resp.Status != "challenge" || resp.Challenge.Type != domain.ProviderImage {
			t.Fatalf("expected image strong challenge, got %+v", resp)
		}
		in, _ := env.stubs[domain.ProviderImage].lastCreate()
		if in.Strength != providers.StrengthStrong {
			t.Fatalf("expected strong strength, got %q", in.Strength)
		}
	})

	t.Run("preferred type is honoured only when allowed", func(t *testing.T) {
		env := newTestEnv(t)
		cfg := domain.DefaultSiteConfig()
		cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
		cfg.Challenge.StrongOrder = []string{domain.ProviderArithmetic}
		cfg.Challenge.AudioAlternative = true
		f := env.newSite(cfg)
		req := env.botRequest(f)
		req.PreferredType = domain.ProviderAudio
		resp, err := env.create(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Challenge == nil || resp.Challenge.Type != domain.ProviderAudio {
			t.Fatalf("expected audio challenge for preferred_type, got %+v", resp)
		}
		// The requested provider is not in the interactive order, so it is used
		// but still with interactive strength.
		in, _ := env.stubs[domain.ProviderAudio].lastCreate()
		if in.Action != "signup" {
			t.Fatalf("action not propagated: %q", in.Action)
		}

		cfg.Challenge.AudioAlternative = false
		f2 := env.newSite(cfg)
		req = env.botRequest(f2)
		req.PreferredType = domain.ProviderAudio
		resp, err = env.create(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Challenge == nil || resp.Challenge.Type != domain.ProviderArithmetic {
			t.Fatalf("audio must be refused when audio_alternative is false, got %+v", resp.Challenge)
		}
		// Unlisted types are ignored too.
		req.PreferredType = domain.ProviderImage
		resp, _ = env.create(req)
		if resp.Challenge.Type != domain.ProviderArithmetic {
			t.Fatalf("unlisted preferred_type should be ignored, got %s", resp.Challenge.Type)
		}
		// A client cannot downgrade to the silent PoW when its band calls for an
		// interactive challenge: pow is not in this site's interactive order.
		req.PreferredType = domain.ProviderPoW
		resp, _ = env.create(req)
		if resp.Challenge == nil || resp.Challenge.Type != domain.ProviderArithmetic {
			t.Fatalf("pow preference must not bypass the challenge band, got %+v", resp.Challenge)
		}
		// Pow is honoured when it is part of the band's order (monitor band).
		cfg2 := domain.DefaultSiteConfig()
		cfg2.Risk.Thresholds = domain.RiskThresholds{PassiveApprove: 1, Monitor: 20, Challenge: 70, Strong: 90}
		cfg2.Risk.Collectors = domain.RiskCollectors{UserAgent: true, Headers: true, Browser: true}
		f3 := env.newSite(cfg2)
		req3 := env.chromeRequest(f3)
		req3.Browser = domain.BrowserReport{} // score 20 -> monitor band -> pow
		req3.HTTP.Origin = ""
		req3.PreferredType = domain.ProviderPoW
		resp3, err := env.create(req3)
		if err != nil {
			t.Fatal(err)
		}
		if resp3.Challenge == nil || resp3.Challenge.Type != domain.ProviderPoW {
			t.Fatalf("pow preference should be honoured in the monitor band, got %+v", resp3.Challenge)
		}
	})

	t.Run("block band rejects with risk_blocked", func(t *testing.T) {
		env := newTestEnv(t)
		cfg := domain.DefaultSiteConfig()
		cfg.Risk.Thresholds = domain.RiskThresholds{PassiveApprove: 1, Monitor: 2, Challenge: 3, Strong: 4}
		cfg.Risk.Collectors = domain.RiskCollectors{UserAgent: true, Headers: true, Browser: true, Session: true, Behavior: true}
		f := env.newSite(cfg)
		_, err := env.create(env.chromeRequest(f))
		if code(err) != CodeRiskBlocked {
			t.Fatalf("expected risk_blocked, got %v", err)
		}
		e, _ := AsError(err)
		if e.Status != http.StatusTooManyRequests {
			t.Fatalf("risk_blocked should be 429, got %d", e.Status)
		}
		env.flush()
		if logs, _ := env.store.ListAudit(env.ctx, f.site.ID, "risk.blocked", 5); len(logs) != 1 {
			t.Fatalf("expected a risk.blocked audit entry, got %d", len(logs))
		}
	})
}

func TestSessionHandling(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f := env.newSite(cfg)

	// An invalid session token yields a fresh session and a risk signal.
	req := env.botRequest(f)
	req.SessionToken = "ses_this-token-does-not-exist"
	resp, err := env.create(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.SessionToken == "" || resp.SessionToken == req.SessionToken {
		t.Fatal("invalid session token must be replaced by a new session")
	}
	found := false
	for _, s := range resp.Report.Signals {
		if s.Name == "session.token" && s.Available && s.Points > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a positive session.token signal: %s", resp.Report.Summary)
	}

	// The returned session token is valid and reused across challenges.
	req2 := env.botRequest(f)
	req2.SessionToken = resp.SessionToken
	resp2, err := env.create(req2)
	if err != nil {
		t.Fatal(err)
	}
	if resp2.SessionToken != resp.SessionToken {
		t.Fatal("valid session token should be echoed back unchanged")
	}
	// A cookie that does not match the resolved session is flagged.
	req3 := env.botRequest(f)
	req3.SessionToken = resp.SessionToken
	req3.HTTP.CookieSession = "ses_some-other-session"
	req3.Browser = domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: true, InitMS: 5}
	resp3, err := env.create(req3)
	if err != nil {
		t.Fatal(err)
	}
	mismatch := false
	for _, s := range resp3.Report.Signals {
		if s.Name == "session.cookie" && s.Available && s.Value == "mismatch" && s.Points > 0 {
			mismatch = true
		}
	}
	if !mismatch {
		t.Fatalf("expected a cookie mismatch signal, got: %s", resp3.Report.Summary)
	}

	// Wrong-site and unknown requests are rejected.
	if _, err := env.create(CreateRequest{SiteKey: "pub_unknown", HTTP: HTTPMeta{IP: "1.2.3.4"}}); code(err) != CodeInvalidSiteKey {
		t.Fatalf("expected invalid_sitekey, got %v", err)
	}
	bad := env.botRequest(f)
	bad.Action = "bad action!"
	if _, err := env.create(bad); code(err) != CodeInvalidRequest {
		t.Fatalf("expected invalid_request for bad action, got %v", err)
	}
}

func TestAuditAndProviderInterfaces(t *testing.T) {
	// Siteverify missing/empty inputs never panic and always return a result.
	env := newTestEnv(t)
	res, err := env.eng.SiteVerify(env.ctx, SiteVerifyRequest{})
	if err != nil || res.Success || len(res.ErrorCodes) != 1 {
		t.Fatalf("empty siteverify: res=%+v err=%v", res, err)
	}
	// Unknown challenge ids return storage.ErrNotFound from the store.
	if _, err := env.store.GetChallenge(env.ctx, "chl_nope"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expected storage.ErrNotFound, got %v", err)
	}
}

func TestVerify_RateLimitBeforeAbuseEvents(t *testing.T) {
	env := newTestEnv(t, func(c *config.Config) {
		c.Limits.VerifyPerMinuteIP = 3
	})
	f := env.newSite(domain.DefaultSiteConfig())
	limited := 0
	for i := 0; i < 20; i++ {
		_, err := env.verify("chl_doesnotexist_1234567890", "", "7")
		switch {
		case code(err) == CodeRateLimited:
			limited++
		case code(err) == CodeChallengeNotFound:
			if i >= 3 {
				t.Fatalf("request %d: expected rate limit before lookup, got challenge_not_found", i+1)
			}
		default:
			t.Fatalf("request %d: unexpected error %v", i+1, err)
		}
	}
	if limited != 17 {
		t.Fatalf("expected 17 rate-limited requests, got %d", limited)
	}
	// Abuse events are recorded, but throttled: far fewer rows than requests.
	// (No siteID filter: unknown challenges pass an empty site.)
	n, err := env.store.CountEventsSince(env.ctx, domain.ScopeEndpointAbuse, env.eng.HashIP("198.51.100.7"), "", env.clock.Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if n < 1 || n > 3 {
		t.Fatalf("expected 1-3 throttled endpoint abuse events for 20 requests, got %d", n)
	}
	_ = f
}

func TestVerify_DetachedFinishSurvivesCancelledRequest(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f := env.newSite(cfg)
	created, err := env.create(env.botRequest(f))
	if err != nil {
		t.Fatal(err)
	}
	env.stubs[domain.ProviderArithmetic].delay = 100 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	raw, _ := json.Marshal("42")
	type outcome struct {
		res *VerifyResponse
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := env.eng.VerifyChallenge(ctx, VerifyRequest{
			ChallengeID: created.Challenge.ID, SessionToken: created.SessionToken, Answer: raw, IP: "198.51.100.7",
		})
		done <- outcome{res, err}
	}()
	time.Sleep(25 * time.Millisecond)
	cancel() // client disconnects while the provider is still checking

	out := <-done
	if out.err != nil {
		t.Fatalf("verification should finish despite client cancel, got error: %v", out.err)
	}
	if out.res == nil || out.res.Status != "verified" || out.res.Token == "" {
		t.Fatalf("expected a verified response with a token, got %+v", out.res)
	}
	row, err := env.store.GetChallenge(env.ctx, created.Challenge.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.State != domain.StateVerified {
		t.Fatalf("challenge should be VERIFIED, got %s", row.State)
	}
	// The token from the detached finish is redeemable.
	res, _ := env.siteverify(f.secretKey, out.res.Token, "198.51.100.7")
	if !res.Success {
		t.Fatalf("token from detached finish should redeem: %+v", res)
	}
}

func TestVerify_StaleVerifyingIsRecovered(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f := env.newSite(cfg)
	created, err := env.create(env.botRequest(f))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a verifier that claimed the challenge and crashed.
	ok, err := env.store.BeginChallengeVerify(env.ctx, created.Challenge.ID, env.clock)
	if err != nil || !ok {
		t.Fatalf("begin verify: ok=%v err=%v", ok, err)
	}
	// Immediately after, the challenge is busy.
	if _, err := env.verify(created.Challenge.ID, created.SessionToken, "42"); code(err) != CodeVerificationBusy {
		t.Fatalf("expected verification_in_progress while fresh, got %v", err)
	}
	env.clock = env.clock.Add(31 * time.Second)
	res, err := env.verify(created.Challenge.ID, created.SessionToken, "42")
	if err != nil {
		t.Fatalf("stale verifying challenge should be recoverable, got error: %v", err)
	}
	if res.Status != "verified" || res.Token == "" {
		t.Fatalf("expected verified after stale recovery, got %+v", res)
	}
	row, _ := env.store.GetChallenge(env.ctx, created.Challenge.ID)
	if row.State != domain.StateVerified {
		t.Fatalf("expected VERIFIED, got %s", row.State)
	}
}

func TestVerify_ClientClaimsCannotOverrideServerSignals(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
	f := env.newSite(cfg)
	req := env.botRequest(f)
	// A bot claims to be a full-featured browser; server-observed signals still dominate.
	req.Browser = domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: true, InitMS: 9}
	resp, err := env.create(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != "challenge" || resp.Report.Band == domain.BandPassive {
		t.Fatalf("forged browser claims must not grant passive approval: %+v band=%s score=%d", resp.Status, resp.Report.Band, resp.Report.Score)
	}
}

func TestHashIP_BucketsIPv6To64(t *testing.T) {
	env := newTestEnv(t)
	a := env.eng.HashIP("2001:db8:1:2::1")
	b := env.eng.HashIP("2001:db8:1:2:ffff:aaaa:bbbb:cccc")
	if a != b {
		t.Fatal("addresses in the same IPv6 /64 must share a bucket")
	}
	c := env.eng.HashIP("2001:db8:1:3::1")
	if a == c {
		t.Fatal("different IPv6 /64s must not share a bucket")
	}
	if env.eng.HashIP("203.0.113.7") == env.eng.HashIP("203.0.113.8") {
		t.Fatal("distinct IPv4 addresses must not share a bucket")
	}
	if env.eng.HashIP("::ffff:203.0.113.7") != env.eng.HashIP("203.0.113.7") {
		t.Fatal("IPv4-mapped IPv6 addresses must bucket with the IPv4 address")
	}
}

func TestVerifyAdminLoginToken(t *testing.T) {
	env := newTestEnv(t)
	baseClock := env.clock
	cfg := domain.DefaultSiteConfig()
	kp, err := token.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	site := &domain.Site{ID: token.NewID(token.PrefixSite, 12), Name: "admin-login-internal", Internal: true, CreatedAt: env.clock, UpdatedAt: env.clock}
	key := &domain.SiteKey{ID: kp.KeyID, SiteID: site.ID, PublicKey: kp.PublicKey, SecretHash: kp.SecretHash, CreatedAt: env.clock}
	if err := env.store.CreateSite(env.ctx, site, &cfg, key); err != nil {
		t.Fatalf("create internal site: %v", err)
	}
	if err := env.store.SetMeta(env.ctx, MetaAdminLoginSiteID, site.ID); err != nil {
		t.Fatalf("set meta: %v", err)
	}
	internal := siteFixture{site: site, cfg: cfg, publicKey: kp.PublicKey, secretKey: kp.SecretKey}
	makeToken := func(f siteFixture, action string) string {
		t.Helper()
		req := env.chromeRequest(f)
		req.Action = action
		resp, err := env.create(req)
		if err != nil {
			t.Fatalf("create challenge: %v", err)
		}
		if resp.Status != "verified" || resp.Token == "" {
			t.Fatalf("expected passive verification token, got %+v", resp)
		}
		return resp.Token
	}

	// A token from an internal site with a wrong action (or a normal site) is rejected.
	normal := env.newSite(domain.DefaultSiteConfig())
	wrongAction := makeToken(internal, "signup")
	if err := env.eng.VerifyAdminLoginToken(env.ctx, wrongAction, "iphash"); !errors.Is(err, ErrInvalidAdminChallenge) {
		t.Fatalf("wrong action: got %v, want ErrInvalidAdminChallenge", err)
	}
	normalToken := makeToken(normal, AdminLoginAction)
	if err := env.eng.VerifyAdminLoginToken(env.ctx, normalToken, "iphash"); !errors.Is(err, ErrInvalidAdminChallenge) {
		t.Fatalf("token from normal site: got %v, want ErrInvalidAdminChallenge", err)
	}
	// The normal-site token was not consumed by the rejected admin attempt.
	sv, err := env.siteverify(normal.secretKey, normalToken, "203.0.113.5")
	if err != nil || !sv.Success {
		t.Fatalf("normal token should still redeem for its own site: %+v err=%v", sv, err)
	}

	// Valid token is accepted once, then rejected as a replay.
	tok := makeToken(internal, AdminLoginAction)
	if err := env.eng.VerifyAdminLoginToken(env.ctx, tok, "iphash"); err != nil {
		t.Fatalf("valid admin token rejected: %v", err)
	}
	if err := env.eng.VerifyAdminLoginToken(env.ctx, tok, "iphash"); !errors.Is(err, ErrInvalidAdminChallenge) {
		t.Fatalf("replay: got %v, want ErrInvalidAdminChallenge", err)
	}
	if err := env.eng.VerifyAdminLoginToken(env.ctx, "", "iphash"); !errors.Is(err, ErrInvalidAdminChallenge) {
		t.Fatalf("empty token: got %v, want ErrInvalidAdminChallenge", err)
	}
	if err := env.eng.VerifyAdminLoginToken(env.ctx, "vfy_unknown", "iphash"); !errors.Is(err, ErrInvalidAdminChallenge) {
		t.Fatalf("unknown token: got %v, want ErrInvalidAdminChallenge", err)
	}

	// Expired tokens are rejected.
	expired := makeToken(internal, AdminLoginAction)
	env.clock = baseClock.Add(5 * time.Minute)
	if err := env.eng.VerifyAdminLoginToken(env.ctx, expired, "iphash"); !errors.Is(err, ErrInvalidAdminChallenge) {
		t.Fatalf("expired: got %v, want ErrInvalidAdminChallenge", err)
	}

	// A meta pointer to a non-internal site is rejected before consuming.
	env.clock = baseClock
	if err := env.store.SetMeta(env.ctx, MetaAdminLoginSiteID, normal.site.ID); err != nil {
		t.Fatal(err)
	}
	other := makeToken(normal, AdminLoginAction)
	if err := env.eng.VerifyAdminLoginToken(env.ctx, other, "iphash"); !errors.Is(err, ErrInvalidAdminChallenge) {
		t.Fatalf("non-internal site: got %v, want ErrInvalidAdminChallenge", err)
	}
}

func TestCreateChallenge_ForceChallenge(t *testing.T) {
	cases := []struct {
		name     string
		force    string
		wantType string
	}{
		{"image always", domain.ProviderImage, domain.ProviderImage},
		{"arithmetic always", domain.ProviderArithmetic, domain.ProviderArithmetic},
		{"text always", domain.ProviderText, domain.ProviderText},
		{"pow always", domain.ProviderPoW, domain.ProviderPoW},
		{"auto uses interactive order", "auto", domain.ProviderArithmetic},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestEnv(t)
			cfg := domain.DefaultSiteConfig()
			cfg.Challenge.ForceChallenge = tc.force
			cfg.Challenge.InteractiveOrder = []string{domain.ProviderArithmetic}
			cfg.Challenge.StrongOrder = []string{domain.ProviderText}
			f := env.newSite(cfg)

			resp, err := env.create(env.chromeRequest(f))
			if err != nil {
				t.Fatalf("create: %v", err)
			}
			if resp.Status != "challenge" || resp.Challenge == nil {
				t.Fatalf("forced challenge must not pass passively: %+v", resp)
			}
			if resp.Challenge.Type != tc.wantType {
				t.Fatalf("challenge type = %q, want %q", resp.Challenge.Type, tc.wantType)
			}
			// Risk scoring still runs and is reported unchanged.
			if resp.Report.Band != domain.BandPassive || resp.Report.Score >= 20 {
				t.Fatalf("expected original passive report, got %d/%s", resp.Report.Score, resp.Report.Band)
			}
			if in, ok := env.stubs[tc.wantType].lastCreate(); !ok || in.Strength != providers.StrengthInteractive {
				t.Fatalf("provider create input = %+v ok=%v", in, ok)
			}
			env.flush()
			logs, _ := env.store.ListAudit(env.ctx, f.site.ID, "challenge.issued", 10)
			if len(logs) == 0 || !strings.Contains(string(logs[0].Data), `"force_challenge":"`+tc.force+`"`) {
				t.Fatalf("expected force_challenge in audit, got %+v", logs)
			}
		})
	}
}

func TestCreateChallenge_ForceChallengeDoesNotOverrideBlock(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Challenge.ForceChallenge = domain.ProviderImage
	// Clean Chrome scores 8; with these thresholds it lands in the block band.
	cfg.Risk.Thresholds = domain.RiskThresholds{PassiveApprove: 1, Monitor: 2, Challenge: 3, Strong: 4}
	f := env.newSite(cfg)
	_, err := env.create(env.chromeRequest(f))
	if err == nil {
		t.Fatal("block-band request must stay blocked when a challenge is forced")
	}
	if e, ok := AsError(err); !ok || e.Code != CodeRiskBlocked {
		t.Fatalf("expected risk_blocked, got %v", err)
	}
}

func TestInstallAliasStableAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "verity.db")
	cfg := config.Default()
	cfg.Env = "development"
	cfg.BaseURL = "http://localhost:8080"
	cfg.DataDir = dir

	open := func(path string) (string, string) {
		store, err := sqlite.Open(path, 4)
		if err != nil {
			t.Fatalf("open %s: %v", path, err)
		}
		defer store.Close()
		reg := providers.NewRegistry()
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		eng, err := New(context.Background(), &cfg, store, reg, nil, quiet)
		if err != nil {
			t.Fatalf("new engine: %v", err)
		}
		defer eng.Close()
		return eng.InstallAlias(), eng.StorageTag()
	}

	alias1, tag1 := open(dbPath)
	alias2, tag2 := open(dbPath)
	if alias1 == "" || alias1 != alias2 {
		t.Fatalf("alias not stable across reopen: %q vs %q", alias1, alias2)
	}
	if tag1 != tag2 {
		t.Fatalf("storage tag not stable across reopen: %q vs %q", tag1, tag2)
	}
	alias3, _ := open(filepath.Join(t.TempDir(), "other.db"))
	if alias3 == alias1 {
		t.Fatalf("different database produced same alias %q", alias3)
	}
}
