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
		{ID: "flag-low", Enabled: true, Expression: `req.risk < 20`, Action: "flag"},
		{ID: "limit-scripts", Enabled: true, Expression: `req.user_agent.contains("python-requests")`, Action: "limited",
			Limits: domain.PolicyLimits{PerMinute: 5, PerDay: 100}},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	f := env.newSite(cfg)
	// flag observes but keeps passive approval for a clean browser.
	resp, err := env.create(env.chromeRequest(f))
	if err != nil || resp.Status != "verified" || resp.Token == "" {
		t.Fatalf("flag should preserve passive approval: %+v %v", resp, err)
	}
	// limited issues a limited policy token without challenge.
	req := env.botRequest(f)
	req.HTTP.UserAgent = "python-requests/2.32.3"
	req.Browser = domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: true}
	resp, err = env.create(req)
	if err != nil {
		t.Fatalf("limited create: %v", err)
	}
	if resp.Status != "verified" || resp.Token == "" {
		t.Fatalf("expected limited token, got %+v", resp)
	}
	sv, err := env.siteverify(f.secretKey, resp.Token, "198.51.100.7")
	if err != nil || !sv.Success || sv.Access != "limited" {
		t.Fatalf("limited siteverify: %+v %v", sv, err)
	}
}
