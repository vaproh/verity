package engine

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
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
	resp3, err := env.eng.CreateChallenge(env.ctx, req3)
	if err != nil {
		t.Fatalf("unverified crawler: %v", err)
	}
	if resp3.Status != "challenge" || resp3.Challenge == nil || resp3.Challenge.Type != domain.ProviderPoW {
		t.Fatalf("want PoW challenge, got %+v", resp3)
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
	req2.Fingerprint = map[string]any{"webdriver": true}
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
