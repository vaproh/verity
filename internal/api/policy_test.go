package api_test

import (
	"testing"

	"github.com/vaproh/verity/internal/config"
)

func TestPolicyPatchAndPreviewEndpoint(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) { c.Env = "development" })
	csrf := a.login()
	site := a.createSite(csrf, "policy-site", map[string]any{
		"policies": map[string]any{
			"version":        1,
			"default_action": "allow",
			"rules": []map[string]any{
				{"id": "block-scripts", "enabled": true, "expression": `req.agent_class == "http_library"`, "action": "block", "reason": "scripts"},
			},
		},
	})
	if len(site.Config.Policies.Rules) != 1 {
		t.Fatalf("policy patch not persisted: %+v", site.Config.Policies)
	}
	headers := map[string]string{"X-CSRF-Token": csrf}
	// Matches the http_library rule.
	resp, data := a.json("POST", "/api/v1/admin/sites/"+site.ID+"/policies/evaluate", map[string]any{
		"request": map[string]any{"action": "signup", "agent_class": "http_library", "user_agent": "python-requests/2.0", "risk": 10},
	}, headers)
	expectStatus(t, resp, data, 200)
	m := decode(t, data)
	decision := m["decision"].(map[string]any)
	if decision["action"] != "block" || decision["matched"] != true || decision["rule_id"] != "block-scripts" {
		t.Fatalf("unexpected policy decision: %s", data)
	}
	// Single expression preview.
	resp, data = a.json("POST", "/api/v1/admin/sites/"+site.ID+"/policies/evaluate", map[string]any{
		"expression": `req.agent_class == "human" && req.risk < 20`,
		"request":    map[string]any{"agent_class": "human", "risk": 5},
	}, headers)
	expectStatus(t, resp, data, 200)
	m = decode(t, data)
	if m["matched"] != true {
		t.Fatalf("expression preview = %s", data)
	}
	// Invalid expression draft is rejected 422.
	resp, data = a.json("POST", "/api/v1/admin/sites/"+site.ID+"/policies/evaluate", map[string]any{
		"policy":  map[string]any{"version": 1, "default_action": "allow", "rules": []map[string]any{{"id": "bad", "enabled": true, "expression": "req.unknown == 1", "action": "block"}}},
		"request": map[string]any{"action": "signup"},
	}, headers)
	expectStatus(t, resp, data, 422)
	// Presets endpoint.
	resp, data = a.json("GET", "/api/v1/admin/policies/presets", nil, nil)
	expectStatus(t, resp, data, 200)
	m = decode(t, data)
	presets := m["presets"].(map[string]any)
	for _, name := range []string{"balanced", "strict", "privacy", "permissive"} {
		if _, ok := presets[name]; !ok {
			t.Fatalf("missing preset %q in %s", name, data)
		}
	}
}
