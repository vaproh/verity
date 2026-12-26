package api_test

import (
	"context"
	"crypto/sha256"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/engine"
)

func TestAdminTrafficAndIntegrityEndpoints(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "hardening-site", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}

	// Default traffic state.
	resp, data := a.json("GET", "/api/v1/admin/sites/"+site.ID, nil, nil)
	expectStatus(t, resp, data, 200)
	m := decode(t, data)
	tr := m["traffic"].(map[string]any)
	if tr["mode"] != "normal" || tr["auto"] != true {
		t.Fatalf("unexpected default traffic: %s", data)
	}

	// Manual override.
	resp, data = a.json("PUT", "/api/v1/admin/sites/"+site.ID+"/traffic", map[string]any{"mode": "under_attack"}, auth)
	expectStatus(t, resp, data, 200)
	tr = decode(t, data)["traffic"].(map[string]any)
	if tr["mode"] != "under_attack" || tr["auto"] != false {
		t.Fatalf("unexpected manual traffic: %s", data)
	}
	// Invalid mode.
	resp, data = a.json("PUT", "/api/v1/admin/sites/"+site.ID+"/traffic", map[string]any{"mode": "panic"}, auth)
	expectStatus(t, resp, data, 422)
	// Auto reset.
	resp, data = a.json("PUT", "/api/v1/admin/sites/"+site.ID+"/traffic", map[string]any{"mode": ""}, auth)
	expectStatus(t, resp, data, 200)
	tr = decode(t, data)["traffic"].(map[string]any)
	if tr["auto"] != true {
		t.Fatalf("expected auto traffic: %s", data)
	}

	// Integrity marker creation/list/hit/delete.
	resp, data = a.json("POST", "/api/v1/admin/sites/"+site.ID+"/integrity", map[string]any{"label": "repo-marker", "kind": "marker"}, auth)
	expectStatus(t, resp, data, 201)
	item := decode(t, data)["item"].(map[string]any)
	token, _ := item["token"].(string)
	id, _ := item["id"].(string)
	if token == "" || id == "" {
		t.Fatalf("missing item fields: %s", data)
	}
	// Public marker endpoint always 404s and records a hit.
	resp, data = a.doWith(a.pub, "GET", "/c/"+token, "", nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("canary endpoint status = %d, want 404", resp.StatusCode)
	}
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID+"/integrity", nil, nil)
	expectStatus(t, resp, data, 200)
	items := decode(t, data)["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("want 1 item, got %s", data)
	}
	hits := items[0].(map[string]any)["hits"].(float64)
	if hits != 1 {
		t.Fatalf("want hits=1, got %v", hits)
	}
	resp, data = a.json("DELETE", "/api/v1/admin/sites/"+site.ID+"/integrity/"+id, nil, auth)
	expectStatus(t, resp, data, 204)
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID+"/integrity", nil, nil)
	expectStatus(t, resp, data, 200)
	if len(decode(t, data)["items"].([]any)) != 0 {
		t.Fatalf("expected empty list: %s", data)
	}

	// Action policy overrides can be added and removed (whole-section replace).
	pol := map[string]any{"min_assurance": "pow", "token_ttl_seconds": 120, "bind_remoteip": "off", "max_per_minute": 60, "max_per_hour": 1000, "max_per_day": 10000}
	resp, data = a.json("PATCH", "/api/v1/admin/sites/"+site.ID, map[string]any{"config": map[string]any{
		"action_policy": map[string]any{"default": pol, "actions": map[string]any{"checkout": pol}},
	}}, auth)
	expectStatus(t, resp, data, 200)
	resp, data = a.json("PATCH", "/api/v1/admin/sites/"+site.ID, map[string]any{"config": map[string]any{
		"action_policy": map[string]any{"default": pol, "actions": map[string]any{}},
	}}, auth)
	expectStatus(t, resp, data, 200)
	m = decode(t, data)
	// Response shape for PATCH may differ; read back the site config.
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID, nil, nil)
	expectStatus(t, resp, data, 200)
	cfg := decode(t, data)["config"].(map[string]any)["action_policy"].(map[string]any)
	if acts := cfg["actions"].(map[string]any); len(acts) != 0 {
		t.Fatalf("action override should be removed, got %v", acts)
	}

	// Validation failures.
	resp, data = a.json("POST", "/api/v1/admin/sites/"+site.ID+"/integrity", map[string]any{"label": "", "kind": "marker"}, auth)
	expectStatus(t, resp, data, 422)
	resp, data = a.json("PATCH", "/api/v1/admin/sites/"+site.ID, map[string]any{"config": map[string]any{
		"action_policy": map[string]any{"default": map[string]any{"min_assurance": "bogus"}},
	}}, auth)
	expectStatus(t, resp, data, 422)
}

func TestProductionTicketFlowHTTP(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) {
		c.Env = "production"
		c.BaseURL = "https://example.test"
	})
	csrf := a.login()
	site := a.createSite(csrf, "prod-site", map[string]any{
		"challenge":    map[string]any{"force_challenge": "text"},
		"traffic":      map[string]any{"ticket_difficulty": 8},
		"agent_policy": map[string]any{"enabled": false},
		"action_policy": map[string]any{"default": map[string]any{
			"min_assurance": "any", "token_ttl_seconds": 120, "bind_remoteip": "off",
			"max_per_minute": 60, "max_per_hour": 1000, "max_per_day": 10000,
		}},
	})

	// A direct API call without browser evidence is rejected outright.
	_, bare := a.pubJSON("POST", "/api/v1/challenges", map[string]any{
		"sitekey": site.PublicKey, "action": "signup", "hostname": "app.example.com",
	}, chromeHeaders(""))
	if !strings.Contains(string(bare), "browser_required") {
		t.Fatalf("bare challenge request = %s, want browser_required", bare)
	}

	payload := chromePayload(site.PublicKey)
	payload["action"] = "signup"
	payload["hostname"] = "app.example.com"
	payload["fingerprint"] = map[string]any{"v": 1, "platform": "Win32", "screen": "1920x1080@1", "webdriver": false, "trusted": 100, "ptr": 3}
	resp, data := a.pubJSON("POST", "/api/v1/challenges", payload, chromeHeaders(""))
	expectStatus(t, resp, data, 403)
	m := decode(t, data)
	if errorCode(t, data) != engine.CodeTicketRequired {
		t.Fatalf("want ticket_required: %s", data)
	}
	tick := m["ticket"].(map[string]any)
	ticketStr := tick["ticket"].(string)
	clientID := m["client_id"].(string)
	diff := int(tick["difficulty"].(float64))
	nonce := ""
	for n := uint64(0); n < 1<<32; n++ {
		sum := sha256.Sum256([]byte("verity-ticket-v1:" + ticketStr + ":" + strconv.FormatUint(uint64(n), 10)))
		bits := 0
		for _, b := range sum {
			if b == 0 {
				bits += 8
				continue
			}
			for mask := byte(0x80); mask != 0 && b&mask == 0; mask >>= 1 {
				bits++
			}
			break
		}
		if bits >= diff {
			nonce = strconv.FormatUint(uint64(n), 10)
			break
		}
	}
	if nonce == "" {
		t.Fatal("failed to solve ticket")
	}
	payload["client_id"] = clientID
	payload["ticket"] = ticketStr
	payload["ticket_nonce"] = nonce
	resp, data = a.pubJSON("POST", "/api/v1/challenges", payload, chromeHeaders(""))
	expectStatus(t, resp, data, 200)
	res := decode(t, data)
	if res["status"] != "verified" && res["status"] != "challenge" {
		t.Fatalf("unexpected status after ticket: %s", data)
	}
}

func TestAdminAgentSimulatorAndCatalog(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "sim-site", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}

	resp, data := a.json("GET", "/api/v1/admin/agents/catalog", nil, nil)
	expectStatus(t, resp, data, 200)
	cat := decode(t, data)
	if len(cat["categories"].([]any)) == 0 {
		t.Fatalf("catalog missing categories: %s", data)
	}

	resp, data = a.json("POST", "/api/v1/admin/agents/simulate", map[string]any{
		"site_id": site.ID, "user_agent": "Mozilla/5.0 (compatible; GPTBot/1.0; +https://openai.com/gptbot)", "ip": "203.0.113.10",
	}, auth)
	expectStatus(t, resp, data, 200)
	res := decode(t, data)
	cls := res["classification"].(map[string]any)
	dec := res["decision"].(map[string]any)
	if cls["class"] != "ai_training" || cls["crawler"] != "gptbot" || dec["action"] != "block" {
		t.Fatalf("unexpected GPTBot simulation: %s", data)
	}

	resp, data = a.json("POST", "/api/v1/admin/agents/simulate", map[string]any{
		"site_id": site.ID, "user_agent": "Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)", "ip": "104.210.140.130",
	}, auth)
	expectStatus(t, resp, data, 200)
	res = decode(t, data)
	cls = res["classification"].(map[string]any)
	dec = res["decision"].(map[string]any)
	if cls["class"] != "ai_search" || cls["verified"] != true || dec["action"] != "limited" {
		t.Fatalf("unexpected OAI simulation: %s", data)
	}

	resp, data = a.json("POST", "/api/v1/admin/agents/simulate", map[string]any{
		"site_id": site.ID, "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36", "ip": "203.0.113.10",
	}, auth)
	expectStatus(t, resp, data, 200)
	res = decode(t, data)
	if res["classification"].(map[string]any)["class"] != "" {
		t.Fatalf("human UA should have empty class: %s", data)
	}

	resp, data = a.json("POST", "/api/v1/admin/agents/simulate", map[string]any{
		"site_id": site.ID, "user_agent": "curl/8.0", "ip": "not-an-ip",
	}, auth)
	expectStatus(t, resp, data, 422)

	// Audit rows for every outcome shape feed the SQL summary.
	now := time.Now().UTC()
	for _, ev := range []struct {
		event, data string
	}{
		{"agent.blocked", `{"class":"ai_training"}`},
		{"agent.policy_decision", `{"action":"limited","access":"limited"}`},
		{"agent.policy_decision", `{"action":"challenge"}`},
		{"agent.policy_decision", `{"action":"allow","access":"full"}`},
	} {
		if err := a.store.InsertAudit(context.Background(), &domain.AuditLog{
			TS: now, SiteID: site.ID, Actor: "system", Event: ev.event, Level: "info", Data: []byte(ev.data),
		}); err != nil {
			t.Fatal(err)
		}
	}
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID+"/agents/summary", nil, nil)
	expectStatus(t, resp, data, 200)
	sum := decode(t, data)
	for k, want := range map[string]float64{"blocked": 1, "limited": 1, "challenged": 1, "allowed": 1} {
		if sum[k] != want {
			t.Fatalf("summary[%s] = %v, want %v (%s)", k, sum[k], want, data)
		}
	}

	// siteverify rejects an over-long/invalid action instead of ignoring it.
	resp, data = a.pubJSON("POST", "/api/v1/siteverify", map[string]any{
		"secret": "x", "response": "vfy_x", "action": strings.Repeat("a", 65),
	}, nil)
	expectStatus(t, resp, data, 400)
}

func TestPublicMarkerCanaryEndpoint(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "public-marker-site", nil)

	var reference string
	for i := 0; i < 20; i++ {
		resp, data := a.doWith(a.pub, "GET", "/c/"+engine.PublicMarkerRepoREADME, "", nil, nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("public marker status = %d, want 404", resp.StatusCode)
		}
		if i == 0 {
			reference = string(data)
		} else if string(data) != reference {
			t.Fatalf("public marker response changed: %q vs %q", data, reference)
		}
	}
	// Unknown tokens return the same generic 404 and create no audit row.
	resp, unknownBody := a.doWith(a.pub, "GET", "/c/vc_unknownmarker1234567890", "", nil, nil)
	if resp.StatusCode != http.StatusNotFound || string(unknownBody) != reference {
		t.Fatalf("unknown token response differs: status=%d body=%q want %q", resp.StatusCode, unknownBody, reference)
	}
	// Built-in markers match the public token shape and get audited.
	audits, err := a.store.ListAudit(context.Background(), "", "integrity.public_marker_hit", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(audits) != 5 {
		t.Fatalf("audit rows after flood = %d, want 5", len(audits))
	}
	for _, row := range audits {
		if row.SiteID != site.ID {
			t.Fatalf("audit site_id = %q, want %q", row.SiteID, site.ID)
		}
	}
	markers, err := a.store.ListIntegrityMarkers(context.Background(), site.ID)
	if err != nil || len(markers) != 0 {
		t.Fatalf("public marker created marker rows: %d %v", len(markers), err)
	}
}
