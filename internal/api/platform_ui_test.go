package api_test

import (
	"testing"

	"github.com/vaproh/verity/internal/config"
)

func TestDashboardAlignedPlatformEndpoints(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) { c.Env = "development" })
	csrf := a.login()
	site := a.createSite(csrf, "platform-ui", nil)
	hdr := map[string]string{"X-CSRF-Token": csrf}

	// Webhooks: create + PATCH enable/events.
	resp, data := a.json("POST", "/api/v1/admin/webhooks", map[string]any{
		"url": "https://example.com/hook", "events": []string{"agent.blocked"},
	}, hdr)
	expectStatus(t, resp, data, 201)
	wh := decode(t, data)["webhook"].(map[string]any)
	if wh["enabled"] != true {
		t.Fatalf("new webhook not enabled: %v", wh)
	}
	id := wh["id"].(string)
	resp, data = a.json("PATCH", "/api/v1/admin/webhooks/"+id, map[string]any{
		"enabled": false, "events": []string{"challenge.blocked", "policy.match"},
	}, hdr)
	expectStatus(t, resp, data, 200)
	wh = decode(t, data)["webhook"].(map[string]any)
	if wh["enabled"] != false {
		t.Fatalf("webhook did not pause: %v", wh)
	}
	resp, data = a.json("GET", "/api/v1/admin/webhooks", nil, hdr)
	expectStatus(t, resp, data, 200)
	if list := decode(t, data)["webhooks"].([]any); len(list) != 1 {
		t.Fatalf("webhook list = %s", data)
	}

	// Site-scoped share links alias used by the dashboard.
	resp, data = a.json("POST", "/api/v1/admin/sites/"+site.ID+"/share-links", map[string]any{
		"label": "Weekly report", "expires_in_days": 7,
	}, hdr)
	expectStatus(t, resp, data, 201)
	m := decode(t, data)
	link := m["link"].(map[string]any)
	if link["label"] != "Weekly report" || link["url"] == "" {
		t.Fatalf("share link response = %s", data)
	}
	linkID := link["id"].(string)
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID+"/share-links", nil, hdr)
	expectStatus(t, resp, data, 200)
	if links := decode(t, data)["share_links"].([]any); len(links) != 1 {
		t.Fatalf("share link list = %s", data)
	}
	resp, data = a.json("DELETE", "/api/v1/admin/sites/"+site.ID+"/share-links/"+linkID, nil, hdr)
	expectStatus(t, resp, data, 204)

	// Edge verification info card.
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID+"/edge", nil, hdr)
	expectStatus(t, resp, data, 200)
	edge := decode(t, data)["edge"].(map[string]any)
	if edge["algorithm"] != "ML-DSA-65" || edge["public_key"] == "" {
		t.Fatalf("edge info = %s", data)
	}

	// Privacy & retention settings.
	resp, data = a.json("POST", "/api/v1/admin/security/retention", map[string]any{
		"audit_retention_days": 90, "ip_anonymization": false,
	}, hdr)
	expectStatus(t, resp, data, 200)
	posture := decode(t, data)["posture"].(map[string]any)
	if posture["audit_retention_days"].(float64) != 90 || posture["ip_anonymization"] != false {
		t.Fatalf("posture = %s", data)
	}
	resp, data = a.json("POST", "/api/v1/admin/security/retention", map[string]any{
		"audit_retention_days": 2, "ip_anonymization": true,
	}, hdr)
	expectStatus(t, resp, data, 422)
}
