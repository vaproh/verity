package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
)

func TestPublicArenaStats(t *testing.T) {
	a := newAPITest(t, nil)
	alias := a.engine.InstallAlias()

	// Unauthenticated GET on an empty database returns the full zeroed shape.
	resp, data := a.doWith(a.pub, "GET", "/api/v1/arena/stats", "", nil, map[string]string{"Origin": "https://vaproh.github.io"})
	expectStatus(t, resp, data, http.StatusOK)
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want *", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "public, max-age=30" {
		t.Fatalf("Cache-Control = %q, want public, max-age=30", got)
	}
	m := decode(t, data)
	wantKeys := map[string]bool{
		"window": true, "challenges_created": true, "challenges_verified": true,
		"tokens_verified": true, "blocked": true, "agent_blocked": true,
		"agent_limited": true, "integrity_hits": true, "generated_at": true,
	}
	if len(m) != len(wantKeys) {
		t.Fatalf("unexpected field count: %s", data)
	}
	for k := range m {
		if !wantKeys[k] {
			t.Fatalf("unexpected field %q in %s", k, data)
		}
	}
	if m["window"] != "24h" {
		t.Fatalf("window = %v, want 24h", m["window"])
	}
	for _, k := range []string{"challenges_created", "challenges_verified", "tokens_verified", "blocked", "agent_blocked", "agent_limited", "integrity_hits"} {
		if v, ok := m[k].(float64); !ok || v != 0 {
			t.Fatalf("%s = %v, want 0", k, m[k])
		}
	}
	gen, _ := m["generated_at"].(string)
	if _, err := time.Parse(time.RFC3339, gen); err != nil {
		t.Fatalf("generated_at %q is not RFC3339: %v", gen, err)
	}
	// No sensitive keys anywhere in the payload.
	for _, bad := range []string{"site", "user", "ip", "session", "token_hash", "secret"} {
		for k := range m {
			if k != "tokens_verified" && strings.Contains(k, bad) {
				t.Fatalf("sensitive field %q in response: %s", k, data)
			}
		}
	}

	// Alias route returns the same public shape without auth.
	aliasResp, aliasData := a.doWith(a.pub, "GET", "/v/"+alias+"/api/v1/arena/stats", "", nil, nil)
	expectStatus(t, aliasResp, aliasData, http.StatusOK)
	am := decode(t, aliasData)
	if am["window"] != "24h" {
		t.Fatalf("alias response: %s", aliasData)
	}
	if got := aliasResp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("alias Access-Control-Allow-Origin = %q, want *", got)
	}

	// Preflight for GET is allowed on root and alias.
	for _, path := range []string{"/api/v1/arena/stats", "/v/" + alias + "/api/v1/arena/stats"} {
		pre, preData := a.doWith(a.pub, "OPTIONS", path, "", nil, map[string]string{
			"Origin": "https://vaproh.github.io", "Access-Control-Request-Method": "GET",
		})
		if pre.StatusCode != http.StatusNoContent {
			t.Fatalf("OPTIONS %s: status=%d body=%s", path, pre.StatusCode, preData)
		}
		if pre.Header.Get("Access-Control-Allow-Origin") != "https://vaproh.github.io" ||
			!strings.Contains(pre.Header.Get("Access-Control-Allow-Methods"), "GET") {
			t.Fatalf("OPTIONS %s: headers=%v", path, pre.Header)
		}
	}

	// Windowed events show up; events older than 24h do not.
	now := time.Now().UTC()
	for _, e := range []*domain.AuditLog{
		{TS: now.Add(-time.Minute), SiteID: "", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: now.Add(-48 * time.Hour), SiteID: "", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: now.Add(-time.Minute), SiteID: "", Event: "agent.policy_decision", Data: []byte(`{"access":"limited"}`)},
		{TS: now.Add(-time.Minute), SiteID: "", Event: "integrity.canary_hit", Data: []byte(`{}`)},
	} {
		if err := a.store.InsertAudit(context.Background(), e); err != nil {
			t.Fatalf("InsertAudit: %v", err)
		}
	}
	resp, data = a.doWith(a.pub, "GET", "/api/v1/arena/stats", "", nil, nil)
	expectStatus(t, resp, data, http.StatusOK)
	m = decode(t, data)
	if m["blocked"] != float64(1) || m["agent_limited"] != float64(1) || m["integrity_hits"] != float64(1) {
		t.Fatalf("counts after events: %s", data)
	}
}

func TestPublicArenaStatsProductionCache(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) {
		c.Env = "production"
		c.BaseURL = "https://example.test"
	})
	resp, data := a.doWith(a.pub, "GET", "/api/v1/arena/stats", "", nil, nil)
	expectStatus(t, resp, data, http.StatusOK)
	if decode(t, data)["blocked"] != float64(0) {
		t.Fatalf("initial stats: %s", data)
	}
	// A new event inside the 30s cache window does not change the cached reply.
	if err := a.store.InsertAudit(context.Background(), &domain.AuditLog{
		TS: time.Now().UTC(), SiteID: "", Event: "risk.blocked", Data: []byte(`{}`),
	}); err != nil {
		t.Fatal(err)
	}
	resp, data = a.doWith(a.pub, "GET", "/api/v1/arena/stats", "", nil, nil)
	expectStatus(t, resp, data, http.StatusOK)
	if decode(t, data)["blocked"] != float64(0) {
		t.Fatalf("expected cached stats, got %s", data)
	}
}
