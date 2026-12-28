package engine

import (
	"testing"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
)

func TestCognitiveStrongSelectionAndChainEscalation(t *testing.T) {
	env := newTestEnvWithCognitive(t, true, func(c *config.Config) { c.Env = "production" })
	cfg := domain.DefaultSiteConfig()
	cfg.ActionPolicy.Default.MinAssurance = "any"
	cfg.AgentPolicy.Enabled = false
	cfg.Challenge.ForceChallenge = domain.ProviderCognitive
	f := env.newSite(cfg)

	// First visit: ticket, then a single cognitive puzzle (chain 1).
	req := env.chromeRequest(f)
	_, err := env.eng.CreateChallenge(env.ctx, req)
	tr, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("want ticket_required, got %v", err)
	}
	req.ClientID, req.Ticket, req.TicketNonce = tr.ClientID, tr.Ticket.Ticket, solveTicket(t, tr.Ticket)
	resp, err := env.eng.CreateChallenge(env.ctx, req)
	if err != nil || resp.Challenge == nil || resp.Challenge.Type != domain.ProviderCognitive {
		t.Fatalf("first cognitive challenge = %+v, %v", resp, err)
	}
	stub := env.stubs[domain.ProviderCognitive]
	stub.mu.Lock()
	got := stub.creates[len(stub.creates)-1].Config.Cognitive.Chain
	stub.mu.Unlock()
	if got != 1 {
		t.Fatalf("clean first-visit chain = %d, want 1", got)
	}

	// Suspicious browser telemetry escalates the strong challenge to a chain of 2.
	req2 := env.chromeRequest(f)
	req2.Fingerprint["webdriver"] = true
	_, err = env.eng.CreateChallenge(env.ctx, req2)
	tr2, ok := AsTicketRequired(err)
	if !ok {
		t.Fatalf("suspicious want ticket_required, got %v", err)
	}
	req2.ClientID, req2.Ticket, req2.TicketNonce = tr2.ClientID, tr2.Ticket.Ticket, solveTicket(t, tr2.Ticket)
	resp, err = env.eng.CreateChallenge(env.ctx, req2)
	if err != nil || resp.Challenge == nil || resp.Challenge.Type != domain.ProviderCognitive {
		t.Fatalf("suspicious cognitive challenge = %+v, %v", resp, err)
	}
	stub.mu.Lock()
	got = stub.creates[len(stub.creates)-1].Config.Cognitive.Chain
	stub.mu.Unlock()
	if got != 2 {
		t.Fatalf("suspicious chain = %d, want 2", got)
	}
}
