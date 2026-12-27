package engine

import (
	"testing"

	"github.com/vaproh/verity/internal/domain"
)

func TestPolicyBlockRule(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Policies = domain.PolicyConfig{Version: 1, DefaultAction: "allow", Rules: []domain.PolicyRule{
		{ID: "block-requests", Enabled: true, Expression: `req.user_agent.contains("python-requests")`, Action: "block", Reason: "scripted client"},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	f := env.newSite(cfg)
	_, err := env.create(env.botRequest(f))
	if code(err) != CodePolicyBlocked {
		t.Fatalf("error code = %q (%v), want policy_blocked", code(err), err)
	}
	// Clean browser is unaffected by default_action allow.
	if _, err := env.create(env.chromeRequest(f)); err != nil {
		t.Fatalf("clean browser blocked: %v", err)
	}
}

func TestPolicyChallengeHarderAndProvider(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Policies = domain.PolicyConfig{Version: 1, DefaultAction: "allow", Rules: []domain.PolicyRule{
		{ID: "always-pow", Enabled: true, Expression: `req.action == "signup" && req.risk < 50`, Action: "challenge", ChallengeProvider: "pow", Harder: 2, Reason: "tests"},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	f := env.newSite(cfg)
	resp, err := env.create(env.chromeRequest(f))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != "challenge" || resp.Challenge == nil || resp.Challenge.Type != domain.ProviderPoW {
		t.Fatalf("expected pow challenge, got %+v", resp)
	}
	// Default pow difficulty is 8; rule harder=2 -> 10.
	in, _ := env.stubs[domain.ProviderPoW].lastCreate()
	if d := in.Config.PoW.Difficulty; d != 10 {
		t.Fatalf("pow difficulty = %d, want 10", d)
	}
}

func TestPolicyFlagAndLimited(t *testing.T) {
	env := newTestEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Policies = domain.PolicyConfig{Version: 1, DefaultAction: "allow", Rules: []domain.PolicyRule{
		{ID: "flag-only", Enabled: true, Expression: `req.action == "flag-only"`, Action: "flag"},
		{ID: "limit-chrome", Enabled: true, Expression: `req.action == "signup" && req.user_agent.contains("Chrome")`, Action: "limited",
			Limits: domain.PolicyLimits{PerMinute: 5, PerDay: 100}},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	f := env.newSite(cfg)
	// flag observes but keeps the normal passive flow.
	flagReq := env.chromeRequest(f)
	flagReq.Action = "flag-only"
	resp, err := env.create(flagReq)
	if err != nil || resp.Status != "verified" || resp.Token == "" {
		t.Fatalf("flag should preserve passive approval: %+v %v", resp, err)
	}
	// limited issues a limited policy token without challenge for a clean browser.
	resp, err = env.create(env.chromeRequest(f))
	if err != nil {
		t.Fatalf("limited create: %v", err)
	}
	if resp.Status != "verified" || resp.Token == "" {
		t.Fatalf("expected limited token, got %+v", resp)
	}
	sv, err := env.siteverify(f.secretKey, resp.Token, "203.0.113.10")
	if err != nil || !sv.Success || sv.Access != "limited" {
		t.Fatalf("limited siteverify: %+v %v", sv, err)
	}
}

func TestPolicyAllowCannotBypassFirstVisitOrSpoofedTelemetry(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	cfg.Widget.Trigger = "inline"
	cfg.ActionPolicy.Default.MinAssurance = "any"
	cfg.AgentPolicy.Enabled = false
	cfg.Policies = domain.PolicyConfig{Version: 1, DefaultAction: "allow", Rules: []domain.PolicyRule{
		{ID: "allow-signup", Enabled: true, Expression: `req.action == "signup"`, Action: "allow"},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	f := env.newSite(cfg)
	req := env.chromeRequest(f)
	// Attacker supplies spoofed "healthy" telemetry, exactly the isolated-trial bypass.
	req.Browser = domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: true, InitMS: 180}
	req.Fingerprint = map[string]any{"v": 1, "platform": "Linux x86_64", "screen": "1920x1080@1", "webdriver": false, "trusted": 80, "ptr": 25, "key": 12, "focus": 1, "vis": 1, "elapsed": 4200}
	_, err := env.create(req)
	tr, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("first request = %v, want ticket_required", err)
	}
	nonce := solveTicket(t, tr.Ticket)
	req.ClientID = tr.ClientID
	req.Ticket = tr.Ticket.Ticket
	req.TicketNonce = nonce
	resp, err := env.create(req)
	if err != nil {
		t.Fatalf("post-ticket create: %v", err)
	}
	if resp.Status == "verified" || resp.Token != "" {
		t.Fatalf("policy allow bypassed the first-visit strong challenge: %+v", resp)
	}
	if resp.Challenge == nil || resp.Challenge.Type != domain.ProviderImage {
		t.Fatalf("expected strong image challenge, got %+v", resp)
	}
}
