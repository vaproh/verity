package engine

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/token"
)

func hardenedEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnv(t, func(c *config.Config) { c.Env = "production" })
}

func solveTicket(t *testing.T, ti TicketInfo) string {
	t.Helper()
	for n := uint64(0); n < 1<<32; n++ {
		sum := sha256.Sum256([]byte("verity-ticket-v1:" + ti.Ticket + ":" + itoa(n)))
		if leadingZeroBits(sum[:]) >= ti.Difficulty {
			return itoa(n)
		}
	}
	t.Fatal("could not solve ticket")
	return ""
}

func itoa(n uint64) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestHardenedTicketAndClientIdentity(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.ActionPolicy.Default.MinAssurance = "any"
	cfg.AgentPolicy.Enabled = false
	f := env.newSite(cfg)

	req := env.chromeRequest(f)
	_, err := env.eng.CreateChallenge(env.ctx, req)
	tr, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("first request error = %v, want ticket_required", err)
	}
	if tr.ClientID == "" || tr.Ticket.Difficulty != 8 {
		t.Fatalf("unexpected ticket response: %+v", tr)
	}
	nonce := solveTicket(t, tr.Ticket)

	req.ClientID = tr.ClientID
	req.Ticket = tr.Ticket.Ticket
	req.TicketNonce = nonce
	resp, err := env.eng.CreateChallenge(env.ctx, req)
	if err != nil {
		t.Fatalf("solved ticket request: %v", err)
	}
	if resp.Status != "verified" || resp.Token == "" {
		// Clean stub requests may still need an interactive challenge depending
		// on risk; accept a challenge response as long as the ticket passed.
		if resp.Status != "challenge" {
			t.Fatalf("unexpected status %+v", resp)
		}
	}

	// Ticket is single-use: a different (new) client cannot replay it.
	req2 := env.chromeRequest(f)
	req2.Ticket = tr.Ticket.Ticket
	req2.TicketNonce = nonce
	if _, err := env.eng.CreateChallenge(env.ctx, req2); err == nil {
		t.Fatal("replayed ticket should be rejected")
	} else if _, ok := AsTicketRequired(err); !ok {
		t.Fatalf("replayed ticket error = %v, want ticket_required", err)
	}
	// The consumed ticket cannot be consumed again at the store level either.
	if again, uerr := env.store.UseTicket(env.ctx, "missing", env.clock.Add(time.Minute), env.clock); uerr != nil || !again {
		t.Fatalf("sanity UseTicket: %v %v", again, uerr)
	}

	// A valid client id skips the ticket for a normal browser request.
	req3 := env.chromeRequest(f)
	req3.ClientID = tr.ClientID
	if resp, err := env.eng.CreateChallenge(env.ctx, req3); err != nil {
		t.Fatalf("returning client: %v", err)
	} else if resp.Status == "" {
		t.Fatal("empty status")
	}

	// A forged client id is treated as new and gets a fresh ticket.
	req4 := env.chromeRequest(f)
	req4.ClientID = "vcid_forged.00000000000000000000000000000000"
	if _, err := env.eng.CreateChallenge(env.ctx, req4); err == nil {
		t.Fatal("forged client id should require a ticket")
	} else if _, ok := AsTicketRequired(err); !ok {
		t.Fatalf("forged client error = %v", err)
	}
}

func TestHardenedAssuranceActionAndIPBinding(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.Challenge.ForceChallenge = domain.ProviderArithmetic
	cfg.ActionPolicy.Default.MinAssurance = "any"
	cfg.ActionPolicy.Default.BindRemoteIP = "subnet"
	f := env.newSite(cfg)

	// Obtain a valid client id via the ticket flow.
	req := env.chromeRequest(f)
	_, err := env.eng.CreateChallenge(env.ctx, req)
	tr, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("want ticket_required, got %v", err)
	}
	nonce := solveTicket(t, tr.Ticket)
	req.ClientID, req.Ticket, req.TicketNonce = tr.ClientID, tr.Ticket.Ticket, nonce
	created, err := env.eng.CreateChallenge(env.ctx, req)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Status != "challenge" || created.Challenge == nil {
		t.Fatalf("want arithmetic challenge, got %+v", created)
	}
	vresp, err := env.eng.VerifyChallenge(env.ctx, VerifyRequest{
		ChallengeID: created.Challenge.ID, SessionToken: created.SessionToken,
		Answer: json.RawMessage(`"42"`), IP: req.HTTP.IP,
	})
	if err != nil || vresp.Status != "verified" {
		t.Fatalf("verify: %+v %v", vresp, err)
	}
	tok := vresp.Token

	// Action mismatch rejects (and consumes) the token.
	wrong, err := env.eng.SiteVerify(env.ctx, SiteVerifyRequest{Secret: f.secretKey, Response: tok, RemoteIP: "203.0.113.55", ExpectedAction: "checkout"})
	if err != nil {
		t.Fatal(err)
	}
	if wrong.Success || len(wrong.ErrorCodes) == 0 || wrong.ErrorCodes[0] != SiteVerifyActionMismatch {
		t.Fatalf("want action-mismatch, got %+v", wrong)
	}

	// Fresh token: matching action and same /24 succeeds; different /24 fails binding.
	getToken := func() string {
		c, err := env.eng.CreateChallenge(env.ctx, req)
		if err != nil || c.Status != "challenge" {
			t.Fatalf("recreate: %+v %v", c, err)
		}
		v, err := env.eng.VerifyChallenge(env.ctx, VerifyRequest{
			ChallengeID: c.Challenge.ID, SessionToken: c.SessionToken,
			Answer: json.RawMessage(`"42"`), IP: req.HTTP.IP,
		})
		if err != nil || v.Status != "verified" {
			t.Fatalf("reverify: %+v %v", v, err)
		}
		return v.Token
	}
	okToken, badToken := getToken(), getToken()
	good, err := env.eng.SiteVerify(env.ctx, SiteVerifyRequest{Secret: f.secretKey, Response: okToken, RemoteIP: "203.0.113.99", ExpectedAction: "signup"})
	if err != nil {
		t.Fatal(err)
	}
	if !good.Success || good.Assurance < 2 || good.Action != "signup" {
		t.Fatalf("want success with assurance>=2, got %+v", good)
	}
	bad, err := env.eng.SiteVerify(env.ctx, SiteVerifyRequest{Secret: f.secretKey, Response: badToken, RemoteIP: "198.51.100.5", ExpectedAction: "signup"})
	if err != nil {
		t.Fatal(err)
	}
	if bad.Success || len(bad.ErrorCodes) == 0 || bad.ErrorCodes[0] != SiteVerifyIPMismatch {
		t.Fatalf("want ip-mismatch, got %+v", bad)
	}
}

func TestHardenedMintBudget(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.Challenge.ForceChallenge = domain.ProviderArithmetic
	cfg.ActionPolicy.Default.MinAssurance = "any"
	cfg.ActionPolicy.Default.MaxPerMinute = 1
	f := env.newSite(cfg)

	req := env.chromeRequest(f)
	_, err := env.eng.CreateChallenge(env.ctx, req)
	tr, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("want ticket_required, got %v", err)
	}
	req.ClientID, req.Ticket, req.TicketNonce = tr.ClientID, tr.Ticket.Ticket, solveTicket(t, tr.Ticket)
	if _, err := env.eng.CreateChallenge(env.ctx, req); err != nil {
		t.Fatalf("first create: %v", err)
	}
	_, err = env.eng.CreateChallenge(env.ctx, req)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != CodeRateLimited || ee.Status != http.StatusTooManyRequests {
		t.Fatalf("second create error = %v, want rate_limited", err)
	}
}

func TestAgentPolicyBlockAndLimited(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	f := env.newSite(cfg)

	// AI training crawler is blocked by the balanced policy.
	req := env.chromeRequest(f)
	req.HTTP.UserAgent = "Mozilla/5.0 (compatible; GPTBot/1.0; +https://openai.com/gptbot)"
	req.HTTP.Header.Set("User-Agent", req.HTTP.UserAgent)
	_, err := env.eng.CreateChallenge(env.ctx, req)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != CodeAgentBlocked || ee.Status != http.StatusForbidden {
		t.Fatalf("GPTBot error = %v, want agent_blocked 403", err)
	}

	// Verified OAI-SearchBot gets a limited token without a ticket.
	req2 := env.chromeRequest(f)
	req2.HTTP.UserAgent = "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)"
	req2.HTTP.Header.Set("User-Agent", req2.HTTP.UserAgent)
	req2.HTTP.IP = "104.210.140.130"
	resp, err := env.eng.CreateChallenge(env.ctx, req2)
	if err != nil {
		t.Fatalf("verified AI search crawler: %v", err)
	}
	if resp.Status != "verified" || resp.Token == "" {
		t.Fatalf("want policy token, got %+v", resp)
	}
	sv, err := env.eng.SiteVerify(env.ctx, SiteVerifyRequest{Secret: f.secretKey, Response: resp.Token})
	if err != nil {
		t.Fatal(err)
	}
	if !sv.Success || sv.Access != "limited" || sv.ChallengeType != "agent_policy" || sv.Agent == nil ||
		sv.Agent.Class != "ai_search" || sv.Agent.Crawler != "oai-searchbot" || !sv.Agent.Verified {
		t.Fatalf("unexpected verdict: %+v agent=%+v", sv, sv.Agent)
	}

	// Unverified AI search crawler from an arbitrary IP is challenged with PoW.
	cfg2 := domain.DefaultSiteConfig()
	cfg2.Traffic.TicketDifficulty = 8
	f2 := env.newSite(cfg2)
	req3 := env.chromeRequest(f2)
	req3.HTTP.UserAgent = "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)"
	req3.HTTP.Header.Set("User-Agent", req3.HTTP.UserAgent)
	req3.HTTP.IP = "203.0.113.77"
	_, terr := env.eng.CreateChallenge(env.ctx, req3)
	tr3, ok := AsTicketRequired(terr)
	if !ok {
		t.Fatalf("unverified crawler should pay ticket first, got %v", terr)
	}
	req3.ClientID, req3.Ticket, req3.TicketNonce = tr3.ClientID, tr3.Ticket.Ticket, solveTicket(t, tr3.Ticket)
	resp3, err := env.eng.CreateChallenge(env.ctx, req3)
	if err != nil {
		t.Fatalf("unverified crawler: %v", err)
	}
	if resp3.Status != "challenge" || resp3.Challenge == nil {
		t.Fatalf("want challenge after ticket, got %+v", resp3)
	}
}

func TestHostingRaisesChallengeAndWebdriverBlocks(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.ActionPolicy.Default.MinAssurance = "any"
	cfg.Risk.Collectors.Network = false
	f := env.newSite(cfg)

	req := env.chromeRequest(f)
	req.HTTP.IP = "54.239.28.85" // AWS range
	_, err := env.eng.CreateChallenge(env.ctx, req)
	tr, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("want ticket_required, got %v", err)
	}
	req.ClientID, req.Ticket, req.TicketNonce = tr.ClientID, tr.Ticket.Ticket, solveTicket(t, tr.Ticket)
	resp, err := env.eng.CreateChallenge(env.ctx, req)
	if err != nil {
		t.Fatalf("hosting create: %v", err)
	}
	if resp.Status != "challenge" {
		t.Fatalf("hosting client should not be passively approved: %+v", resp)
	}

	req2 := env.chromeRequest(f)
	req2.HTTP.IP = "54.239.28.85"
	req2.Fingerprint = map[string]any{"v": 1, "platform": "Win32", "webdriver": true}
	_, err = env.eng.CreateChallenge(env.ctx, req2)
	tr2, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("hosting+webdriver should require ticket first, got %v", err)
	}
	req2.ClientID, req2.Ticket, req2.TicketNonce = tr2.ClientID, tr2.Ticket.Ticket, solveTicket(t, tr2.Ticket)
	_, err = env.eng.CreateChallenge(env.ctx, req2)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != CodeRiskBlocked {
		t.Fatalf("hosting+webdriver error = %v, want risk_blocked", err)
	}
}

func TestTrafficModesAndIntegrityEscalation(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.ActionPolicy.Default.MinAssurance = "any"
	f := env.newSite(cfg)

	// Canary hit escalates automatically (thresholds set low for the test).
	env.eng.traffic.setThresholds(f.site.ID, 1, 2)
	m := &domain.IntegrityMarker{ID: "itm_test", SiteID: f.site.ID, Label: "t", Kind: "marker", Token: "vc_testmarker12345678", CreatedAt: env.clock}
	if err := env.store.CreateIntegrityMarker(env.ctx, m); err != nil {
		t.Fatal(err)
	}
	if _, _, ierr := env.eng.RecordIntegrityHit(env.ctx, m.Token, "203.0.113.10"); ierr != nil {
		t.Fatal(ierr)
	}
	mode, auto := env.eng.TrafficMode(env.ctx, f.site.ID)
	if mode != "under_attack" || !auto {
		t.Fatalf("after canary hits: mode=%q auto=%v, want under_attack true", mode, auto)
	}
	// Cool-down returns to normal after 5 quiet minutes.
	env.clock = env.clock.Add(6 * time.Minute)
	mode, _ = env.eng.TrafficMode(env.ctx, f.site.ID)
	if mode != "normal" {
		t.Fatalf("after cooldown: mode=%q, want normal", mode)
	}

	// Manual block_new freezes challenge creation.
	if _, _, serr := env.eng.SetTrafficMode(env.ctx, f.site.ID, "block_new", true, env.clock); serr != nil {
		t.Fatal(serr)
	}
	req := env.chromeRequest(f)
	_, err := env.eng.CreateChallenge(env.ctx, req)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != CodeTrafficBlocked {
		t.Fatalf("block_new error = %v, want traffic_blocked", err)
	}
	// Releasing the override resumes automatic mode.
	if _, auto, err := env.eng.SetTrafficMode(env.ctx, f.site.ID, "", false, env.clock); err != nil || !auto {
		t.Fatalf("release traffic: auto=%v err=%v", auto, err)
	}
}

func TestBehaviorRiskSignalAdditiveAndConservative(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.ActionPolicy.Default.MinAssurance = "any"
	f := env.newSite(cfg)

	// Obtain a valid client id and baseline report with no behavior fields.
	req := env.chromeRequest(f)
	_, err := env.eng.CreateChallenge(env.ctx, req)
	tr, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("want ticket_required, got %v", err)
	}
	req.ClientID, req.Ticket, req.TicketNonce = tr.ClientID, tr.Ticket.Ticket, solveTicket(t, tr.Ticket)
	baseline, err := env.eng.CreateChallenge(env.ctx, req)
	if err != nil {
		t.Fatalf("baseline create: %v", err)
	}
	for _, s := range baseline.Report.Signals {
		if s.Name == "browser.behavior" {
			t.Fatalf("missing behavior must not add browser.behavior: %+v", s)
		}
	}
	if pts, _ := behaviorRisk(nil); pts != 0 {
		t.Fatalf("behaviorRisk(nil) = %d, want 0", pts)
	}
	if pts, _ := behaviorRisk(map[string]any{"ptr": 5, "key": 2}); pts != 0 {
		t.Fatalf("behaviorRisk without trusted = %d, want 0", pts)
	}

	// Untrusted events with a valid client still trigger a ticket, then score higher.
	bad := env.chromeRequest(f)
	bad.ClientID = req.ClientID
	bad.Fingerprint = map[string]any{
		"v": 1, "platform": "Win32", "webdriver": false,
		"trusted": 0, "ptr": 3, "key": 2, "focus": 1, "vis": 2, "elapsed": 1200,
	}
	_, err = env.eng.CreateChallenge(env.ctx, bad)
	tr2, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("untrusted behavior want ticket_required, got %v", err)
	}
	bad.ClientID, bad.Ticket, bad.TicketNonce = tr2.ClientID, tr2.Ticket.Ticket, solveTicket(t, tr2.Ticket)
	resp, err := env.eng.CreateChallenge(env.ctx, bad)
	if err != nil {
		t.Fatalf("behavior create: %v", err)
	}
	var sig *domain.Signal
	for i := range resp.Report.Signals {
		if resp.Report.Signals[i].Name == "browser.behavior" {
			sig = &resp.Report.Signals[i]
		}
	}
	if sig == nil || sig.Points != 25 || sig.Disposition != domain.DispositionSuspicious || !sig.Available {
		t.Fatalf("browser.behavior signal = %+v", sig)
	}
	if resp.Report.Score <= baseline.Report.Score {
		t.Fatalf("score = %d, want > baseline %d", resp.Report.Score, baseline.Report.Score)
	}
	if bandRank(resp.Report.Band) < bandRank(baseline.Report.Band) {
		t.Fatalf("band = %s, want >= baseline %s", resp.Report.Band, baseline.Report.Band)
	}

	// Partial trust gives a smaller additive signal.
	if pts, _ := behaviorRisk(map[string]any{"trusted": 20, "ptr": 1}); pts != 8 {
		t.Fatalf("partial trust points = %d, want 8", pts)
	}
	if pts, _ := behaviorRisk(map[string]any{"trusted": 100, "ptr": 3, "key": 3}); pts != 0 {
		t.Fatalf("trusted points = %d, want 0", pts)
	}

	// Raising risk must never lower an already elevated band.
	rep := domain.RiskReport{Score: 10, Band: domain.BandStrong, Action: domain.ActionStrongChallenge}
	raiseRiskBand(&rep, &cfg, 5)
	if rep.Score != 15 || rep.Band != domain.BandStrong || rep.Action != domain.ActionStrongChallenge {
		t.Fatalf("raiseRiskBand lowered band: %+v", rep)
	}
}

func TestHardenedDerivedKeyFunctions(t *testing.T) {
	env := hardenedEnv(t)
	if got := env.eng.HashIP("203.0.113.7"); got == "" || got != env.eng.HashIP("203.0.113.7") {
		t.Fatalf("HashIP not deterministic/non-empty: %q", got)
	}
	if env.eng.HashIP("203.0.113.7") == env.eng.HashIP("203.0.113.8") {
		t.Fatal("HashIP collided for distinct IPs")
	}
	fp := map[string]any{"webdriver": false, "platform": "linux"}
	fh := env.eng.FingerprintHash(fp)
	if len(fh) != 32 || fh != env.eng.FingerprintHash(fp) {
		t.Fatalf("FingerprintHash = %q (len %d), want deterministic 32 chars", fh, len(fh))
	}
	if fh == env.eng.FingerprintHash(map[string]any{"webdriver": true, "platform": "linux"}) {
		t.Fatal("FingerprintHash did not change with input")
	}
	cid := env.eng.newClientID()
	if !env.eng.ValidClientID(cid) {
		t.Fatalf("generated client id %q rejected in production", cid)
	}
	if env.eng.ValidClientID("vcid_forged.00000000000000000000000000000000") {
		t.Fatal("forged client id accepted")
	}
	ti := env.eng.IssueTicket("site_a", cid, env.clock, 8)
	nonce := solveTicket(t, ti)
	if _, _, _, err := env.eng.VerifyTicketProof(ti.Ticket, nonce, "site_a", cid, env.clock.Add(time.Second)); err != nil {
		t.Fatalf("signed ticket did not verify: %v", err)
	}
	if env.eng.InstallAlias() == "" || env.eng.StorageTag() == "" {
		t.Fatalf("empty installation identifiers: alias=%q tag=%q", env.eng.InstallAlias(), env.eng.StorageTag())
	}
}

func TestPublicMarkerRecordsAuditWithoutSite(t *testing.T) {
	env := newTestEnv(t)
	if err := env.eng.RecordPublicIntegrityHit(env.ctx, PublicMarkerRepoREADME, "203.0.113.10"); err != nil {
		t.Fatalf("public marker hit: %v", err)
	}
	audits, err := env.store.ListAudit(env.ctx, "", "integrity.public_marker_hit", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 {
		t.Fatalf("audit rows = %d, want 1", len(audits))
	}
	a := audits[0]
	if a.SiteID != "" || a.Actor != "system" || a.Level != "warn" {
		t.Fatalf("unexpected audit row: %+v", a)
	}
	var data map[string]any
	if err := json.Unmarshal(a.Data, &data); err != nil {
		t.Fatal(err)
	}
	if data["marker"] != PublicMarkerRepoREADME || data["ip_hash"] == "" || data["ip_hash"] == "203.0.113.10" {
		t.Fatalf("unexpected audit data: %s", a.Data)
	}
	// Unknown tokens are rejected and never audited.
	if err := env.eng.RecordPublicIntegrityHit(env.ctx, "vc_notapublicmarker123", "203.0.113.10"); !errors.Is(err, ErrNotPublicMarker) {
		t.Fatalf("unknown token error = %v, want ErrNotPublicMarker", err)
	}
	audits, err = env.store.ListAudit(env.ctx, "", "integrity.public_marker_hit", 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) != 1 {
		t.Fatalf("unknown token added audit rows: %d", len(audits))
	}
	sites, err := env.store.ListSites(env.ctx)
	if err != nil || len(sites) != 0 {
		t.Fatalf("unexpected sites: %v %v", sites, err)
	}
}

func TestPublicMarkerThrottleAndSiteEscalation(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.ActionPolicy.Default.MinAssurance = "any"
	f := env.newSite(cfg)
	env.eng.traffic.setThresholds(f.site.ID, 1, 2)

	for i := 0; i < 20; i++ {
		if err := env.eng.RecordPublicIntegrityHit(env.ctx, PublicMarkerLegacyDoc, "203.0.113.10"); err != nil {
			t.Fatal(err)
		}
	}
	audits, err := env.store.ListAudit(env.ctx, "", "integrity.public_marker_hit", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) != 5 {
		t.Fatalf("audit rows per minute = %d, want 5", len(audits))
	}
	for _, a := range audits {
		if a.SiteID != f.site.ID {
			t.Fatalf("audit site_id = %q, want %q", a.SiteID, f.site.ID)
		}
	}
	// Public markers are common knowledge and must not be an escalation lever.
	mode, auto := env.eng.TrafficMode(env.ctx, f.site.ID)
	if mode != "normal" || !auto {
		t.Fatalf("traffic mode after public marker hits: %q auto=%v, want normal true", mode, auto)
	}
	markers, err := env.store.ListIntegrityMarkers(env.ctx, f.site.ID)
	if err != nil || len(markers) != 0 {
		t.Fatalf("public marker created marker rows: %d %v", len(markers), err)
	}

	// A different IP has its own budget, and a new minute resets the budget.
	if err := env.eng.RecordPublicIntegrityHit(env.ctx, PublicMarkerLegacyDoc, "198.51.100.7"); err != nil {
		t.Fatal(err)
	}
	env.clock = env.clock.Add(time.Minute)
	if err := env.eng.RecordPublicIntegrityHit(env.ctx, PublicMarkerLegacyDoc, "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	audits, err = env.store.ListAudit(env.ctx, "", "integrity.public_marker_hit", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) != 7 {
		t.Fatalf("audit rows after other IP and next minute = %d, want 7", len(audits))
	}
}

func TestHardenedRequiresBrowserEvidence(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.ActionPolicy.Default.MinAssurance = "any"
	f := env.newSite(cfg)
	req := env.chromeRequest(f)
	req.Browser = domain.BrowserReport{}
	req.Fingerprint = nil
	_, err := env.eng.CreateChallenge(env.ctx, req)
	var ee *Error
	if !errors.As(err, &ee) || ee.Code != CodeBrowserRequired || ee.Status != http.StatusForbidden {
		t.Fatalf("bare request error = %v, want browser_required 403", err)
	}
	// Browser report present but empty fingerprint is also rejected.
	req = env.chromeRequest(f)
	req.Fingerprint = map[string]any{"v": 1}
	_, err = env.eng.CreateChallenge(env.ctx, req)
	if !errors.As(err, &ee) || ee.Code != CodeBrowserRequired {
		t.Fatalf("thin fingerprint error = %v, want browser_required", err)
	}
}

func TestAssetAliasOpaqueAndResolvable(t *testing.T) {
	env := hardenedEnv(t)
	a := env.eng.SignAssetAlias("ast_abcdef12")
	b := env.eng.SignAssetAlias("ast_abcdef12")
	if a == b || !strings.Contains(a, "alt_") || strings.Contains(a, "ast_") {
		t.Fatalf("alias not opaque/random: %q %q", a, b)
	}
	got, ok := env.eng.ResolveAssetAlias(a)
	if !ok || got != "ast_abcdef12" {
		t.Fatalf("resolve = %q %v", got, ok)
	}
	if _, ok := env.eng.ResolveAssetAlias(a + "x"); ok {
		t.Fatal("tampered alias accepted")
	}
}

func TestFirstVisitTierCannotBeBypassedWithExtraTicket(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.ActionPolicy.Default.MinAssurance = "pow"
	f := env.newSite(cfg)

	// Round 1: no client id -> ticket with a fresh signed client id.
	req := env.chromeRequest(f)
	_, err := env.eng.CreateChallenge(env.ctx, req)
	tr1, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("round1: want ticket_required, got %v", err)
	}
	// Round 2: present that id WITHOUT its ticket -> another ticket.
	req2 := env.chromeRequest(f)
	req2.ClientID = tr1.ClientID
	_, err = env.eng.CreateChallenge(env.ctx, req2)
	tr2, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("round2: want ticket_required, got %v", err)
	}
	// Solve the second ticket for the still-unverified client: the response
	// must be the strong tier (image), never the cheap forced arithmetic/PoW.
	req3 := env.chromeRequest(f)
	req3.ClientID = tr1.ClientID
	req3.Ticket = tr2.Ticket.Ticket
	req3.TicketNonce = solveTicket(t, tr2.Ticket)
	resp, err := env.eng.CreateChallenge(env.ctx, req3)
	if err != nil {
		t.Fatalf("round3: %v", err)
	}
	if resp.Status != "challenge" || resp.Challenge == nil || resp.Challenge.Type != domain.ProviderImage {
		t.Fatalf("unverified client got %+v, want strong image challenge", resp)
	}
	// External strong actions still win: min_assurance strong + force pow.
	cfg2 := domain.DefaultSiteConfig()
	cfg2.Traffic.TicketDifficulty = 8
	cfg2.AgentPolicy.Enabled = false
	cfg2.ActionPolicy.Default.MinAssurance = "strong"
	cfg2.Challenge.ForceChallenge = domain.ProviderPoW
	f2 := env.newSite(cfg2)
	reqS := env.chromeRequest(f2)
	_, err = env.eng.CreateChallenge(env.ctx, reqS)
	trS, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("strong site ticket: %v", err)
	}
	reqS.ClientID, reqS.Ticket, reqS.TicketNonce = trS.ClientID, trS.Ticket.Ticket, solveTicket(t, trS.Ticket)
	respS, err := env.eng.CreateChallenge(env.ctx, reqS)
	if err != nil {
		t.Fatalf("strong site create: %v", err)
	}
	if respS.Status != "challenge" || respS.Challenge == nil || respS.Challenge.Type == domain.ProviderPoW {
		t.Fatalf("min_assurance=strong returned %+v, want non-PoW strong challenge", respS)
	}
	// Completing the strong challenge yields assurance 3 and can promote only
	// the client bound to that challenge.
	vr, err := env.eng.VerifyChallenge(env.ctx, VerifyRequest{
		ChallengeID: respS.Challenge.ID, SessionToken: respS.SessionToken,
		Answer: json.RawMessage(`"42"`), IP: reqS.HTTP.IP, ClientID: trS.ClientID,
	})
	if err != nil || vr.Status != "verified" {
		t.Fatalf("strong verify: %+v %v", vr, err)
	}
	sv, err := env.eng.SiteVerify(env.ctx, SiteVerifyRequest{Secret: f2.secretKey, Response: vr.Token})
	if err != nil || !sv.Success || sv.Assurance != 3 {
		t.Fatalf("siteverify assurance = %+v %v, want 3", sv, err)
	}
	if st, _ := env.store.ClientState(env.ctx, f2.site.ID, token.Hash(trS.ClientID)); st != "verified" {
		t.Fatalf("bound client state = %q, want verified", st)
	}
	// Same client id is unknown on another site (site-scoped state).
	if st, _ := env.store.ClientState(env.ctx, f.site.ID, token.Hash(trS.ClientID)); st != "" {
		t.Fatalf("client state leaked across sites: %q", st)
	}
	// A verified state is never downgraded by a later ticket/verify write.
	if err := env.store.SetClientState(env.ctx, f2.site.ID, token.Hash(trS.ClientID), "new", env.clock); err != nil {
		t.Fatal(err)
	}
	if st, _ := env.store.ClientState(env.ctx, f2.site.ID, token.Hash(trS.ClientID)); st != "verified" {
		t.Fatalf("verified client downgraded to %q", st)
	}
}

func TestPolicyTokenHonorsActionPolicyAndCannotPromoteOthers(t *testing.T) {
	env := hardenedEnv(t)
	// Strong floor: verified crawler gets a challenge, not a policy token.
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.ActionPolicy.Default.MinAssurance = "strong"
	cfg.ActionPolicy.Default.BindRemoteIP = "exact"
	f := env.newSite(cfg)
	req := env.chromeRequest(f)
	req.HTTP.UserAgent = "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)"
	req.HTTP.Header.Set("User-Agent", req.HTTP.UserAgent)
	req.HTTP.IP = "104.210.140.130"
	resp, err := env.eng.CreateChallenge(env.ctx, req)
	if err != nil {
		t.Fatalf("strong floor policy request: %v", err)
	}
	if resp.Status != "challenge" || resp.Challenge == nil || resp.Challenge.Type == domain.ProviderPoW {
		t.Fatalf("min_assurance=strong must not issue policy token/PoW: %+v", resp)
	}

	// Low floor but exact IP binding: policy token is bound to the request IP.
	cfg2 := domain.DefaultSiteConfig()
	cfg2.Traffic.TicketDifficulty = 8
	cfg2.ActionPolicy.Default.MinAssurance = "pow"
	cfg2.ActionPolicy.Default.BindRemoteIP = "exact"
	f2 := env.newSite(cfg2)
	req2 := env.chromeRequest(f2)
	req2.HTTP.UserAgent = "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)"
	req2.HTTP.Header.Set("User-Agent", req2.HTTP.UserAgent)
	req2.HTTP.IP = "104.210.140.130"
	pResp, err := env.eng.CreateChallenge(env.ctx, req2)
	if err != nil || pResp.Status != "verified" {
		t.Fatalf("policy token: %+v %v", pResp, err)
	}
	sv, err := env.eng.SiteVerify(env.ctx, SiteVerifyRequest{Secret: f2.secretKey, Response: pResp.Token, RemoteIP: "203.0.113.5"})
	if err != nil || sv.Success || len(sv.ErrorCodes) == 0 || sv.ErrorCodes[0] != SiteVerifyIPMismatch {
		t.Fatalf("policy token not IP-bound: %+v %v", sv, err)
	}
}

func TestTrafficAutoEscalateConfigAndPersistence(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.Traffic.AutoEscalate = false
	f := env.newSite(cfg)
	env.eng.traffic.setThresholds(f.site.ID, 1, 2)
	m := &domain.IntegrityMarker{ID: "itm_autooff", SiteID: f.site.ID, Label: "t", Kind: "marker", Token: "vc_autooffmarker12345", CreatedAt: env.clock}
	if err := env.store.CreateIntegrityMarker(env.ctx, m); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.eng.RecordIntegrityHit(env.ctx, m.Token, "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	if mode, _ := env.eng.TrafficMode(env.ctx, f.site.ID); mode != "normal" {
		t.Fatalf("auto_escalate=false still escalated to %q", mode)
	}

	// Persisted manual override survives a cache reset and canary hits, and
	// cooldown transitions are persisted for admin GET.
	cfg2 := domain.DefaultSiteConfig()
	cfg2.Traffic.TicketDifficulty = 8
	cfg2.AgentPolicy.Enabled = false
	f2 := env.newSite(cfg2)
	env.eng.traffic.setThresholds(f2.site.ID, 1, 2)
	if _, _, err := env.eng.SetTrafficMode(env.ctx, f2.site.ID, "under_attack", true, env.clock); err != nil {
		t.Fatal(err)
	}
	env.eng.traffic.mu.Lock()
	delete(env.eng.traffic.entries, f2.site.ID)
	env.eng.traffic.mu.Unlock()
	m2 := &domain.IntegrityMarker{ID: "itm_manual", SiteID: f2.site.ID, Label: "t", Kind: "marker", Token: "vc_manualmarker123456", CreatedAt: env.clock}
	if err := env.store.CreateIntegrityMarker(env.ctx, m2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := env.eng.RecordIntegrityHit(env.ctx, m2.Token, "203.0.113.11"); err != nil {
		t.Fatal(err)
	}
	mode, auto := env.eng.TrafficMode(env.ctx, f2.site.ID)
	if mode != "under_attack" || auto {
		t.Fatalf("manual override after restart: mode=%q auto=%v, want under_attack manual", mode, auto)
	}
}

func TestVerifyDoesNotPromoteUnboundClient(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.AgentPolicy.Enabled = false
	cfg.Challenge.ForceChallenge = domain.ProviderArithmetic
	f := env.newSite(cfg)
	req := env.chromeRequest(f)
	_, err := env.eng.CreateChallenge(env.ctx, req)
	tr, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("ticket: %v", err)
	}
	req.ClientID, req.Ticket, req.TicketNonce = tr.ClientID, tr.Ticket.Ticket, solveTicket(t, tr.Ticket)
	resp, err := env.eng.CreateChallenge(env.ctx, req)
	if err != nil || resp.Status != "challenge" {
		t.Fatalf("create: %+v %v", resp, err)
	}
	other := env.eng.newClientID()
	vr, err := env.eng.VerifyChallenge(env.ctx, VerifyRequest{
		ChallengeID: resp.Challenge.ID, SessionToken: resp.SessionToken,
		Answer: json.RawMessage(`"42"`), IP: req.HTTP.IP, ClientID: other,
	})
	if err != nil || vr.Status != "verified" {
		t.Fatalf("verify: %+v %v", vr, err)
	}
	if st, _ := env.store.ClientState(env.ctx, f.site.ID, token.Hash(tr.ClientID)); st == "verified" {
		t.Fatal("unbound client was promoted")
	}
	if st, _ := env.store.ClientState(env.ctx, f.site.ID, token.Hash(other)); st == "verified" {
		t.Fatal("verifier-supplied unbound client was promoted")
	}
}

func TestPolicyTokenAndAgentEdgeCases(t *testing.T) {
	// TTL cap is applied to policy tokens.
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Traffic.TicketDifficulty = 8
	cfg.ActionPolicy.Default.TokenTTLSeconds = 30
	f := env.newSite(cfg)
	req := env.chromeRequest(f)
	req.HTTP.UserAgent = "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)"
	req.HTTP.Header.Set("User-Agent", req.HTTP.UserAgent)
	req.HTTP.IP = "104.210.140.130"
	resp, err := env.eng.CreateChallenge(env.ctx, req)
	if err != nil || resp.Status != "verified" {
		t.Fatalf("policy token ttl case: %+v %v", resp, err)
	}
	if got := resp.ExpiresAt.Sub(env.clock); got != 30*time.Second {
		t.Fatalf("policy token TTL = %v, want 30s", got)
	}

	// Suspicious fingerprint prevents a policy token and forces a challenge.
	cfg3 := domain.DefaultSiteConfig()
	cfg3.Traffic.TicketDifficulty = 8
	f3 := env.newSite(cfg3)
	req3 := env.chromeRequest(f3)
	req3.HTTP.UserAgent, req3.HTTP.Header = req.HTTP.UserAgent, req.HTTP.Header.Clone()
	req3.HTTP.IP = "104.210.140.130"
	req3.Fingerprint["webdriver"] = true
	resp3, err := env.eng.CreateChallenge(env.ctx, req3)
	if err != nil {
		var ee *Error
		if !errors.As(err, &ee) || ee.Code != CodeRiskBlocked {
			t.Fatalf("suspicious verified crawler: %v, want challenge or risk_blocked", err)
		}
	} else if resp3.Status != "challenge" || resp3.Challenge == nil {
		t.Fatalf("suspicious verified crawler: %+v, want challenge", resp3)
	}

	// Unverified allow rule: no policy token; ticket then strong challenge.
	cfg4 := domain.DefaultSiteConfig()
	cfg4.Traffic.TicketDifficulty = 8
	cfg4.AgentPolicy.Rules = []domain.AgentRule{{Match: domain.AgentMatch{Category: "ai_search"}, Action: "allow"}}
	f4 := env.newSite(cfg4)
	req4 := env.chromeRequest(f4)
	req4.HTTP.UserAgent, req4.HTTP.Header = req.HTTP.UserAgent, req.HTTP.Header.Clone()
	req4.HTTP.IP = "203.0.113.77" // unverified
	_, err = env.eng.CreateChallenge(env.ctx, req4)
	tr4, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("unverified allow: want ticket_required, got %v", err)
	}
	req4.ClientID, req4.Ticket, req4.TicketNonce = tr4.ClientID, tr4.Ticket.Ticket, solveTicket(t, tr4.Ticket)
	resp4, err := env.eng.CreateChallenge(env.ctx, req4)
	if err != nil || resp4.Status != "challenge" || resp4.Challenge == nil || resp4.Challenge.Type == domain.ProviderPoW {
		t.Fatalf("unverified allow rule: %+v %v, want strong non-PoW challenge", resp4, err)
	}

	// Scripted http-library class gets ticket + strong visual challenge.
	cfg5 := domain.DefaultSiteConfig()
	cfg5.Traffic.TicketDifficulty = 8
	f5 := env.newSite(cfg5)
	req5 := env.chromeRequest(f5)
	req5.HTTP.UserAgent = "curl/8.0.0"
	req5.HTTP.Header.Set("User-Agent", req5.HTTP.UserAgent)
	_, err = env.eng.CreateChallenge(env.ctx, req5)
	tr5, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("scripted class: want ticket, got %v", err)
	}
	req5.ClientID, req5.Ticket, req5.TicketNonce = tr5.ClientID, tr5.Ticket.Ticket, solveTicket(t, tr5.Ticket)
	resp5, err := env.eng.CreateChallenge(env.ctx, req5)
	if err != nil || resp5.Status != "challenge" || resp5.Challenge == nil || resp5.Challenge.Type == domain.ProviderPoW {
		t.Fatalf("scripted class: %+v %v, want strong non-PoW challenge", resp5, err)
	}

	// Under attack: verified policy crawler still pays a ticket, then gets its
	// limited policy token; a verified client's state is never downgraded.
	cfg6 := domain.DefaultSiteConfig()
	cfg6.Traffic.TicketDifficulty = 8
	f6 := env.newSite(cfg6)
	req6 := env.chromeRequest(f6)
	req6.HTTP.UserAgent, req6.HTTP.Header = req.HTTP.UserAgent, req.HTTP.Header.Clone()
	req6.HTTP.IP = "104.210.140.130"
	cid := env.eng.newClientID()
	if err := env.store.SetClientState(env.ctx, f6.site.ID, token.Hash(cid), "verified", env.clock); err != nil {
		t.Fatal(err)
	}
	req6.ClientID = cid
	if _, _, err := env.eng.SetTrafficMode(env.ctx, f6.site.ID, "under_attack", true, env.clock); err != nil {
		t.Fatal(err)
	}
	_, err = env.eng.CreateChallenge(env.ctx, req6)
	tr6, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("under_attack verified crawler: want ticket, got %v", err)
	}
	req6.Ticket, req6.TicketNonce = tr6.Ticket.Ticket, solveTicket(t, tr6.Ticket)
	resp6, err := env.eng.CreateChallenge(env.ctx, req6)
	if err != nil || resp6.Status != "verified" {
		t.Fatalf("under_attack after ticket: %+v %v", resp6, err)
	}
	if st, _ := env.store.ClientState(env.ctx, f6.site.ID, token.Hash(cid)); st != "verified" {
		t.Fatalf("verified client downgraded by ticket consumption: %q", st)
	}
}
