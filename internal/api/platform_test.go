package api_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/token"
)

func bearer(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok}
}

func TestAdminAPIKeyScopesAndAudit(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	siteA := a.createSite(csrf, "key-site-a", nil)
	siteB := a.createSite(csrf, "key-site-b", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}

	// Site-scoped key.
	resp, data := a.json("POST", "/api/v1/admin/api-keys", map[string]any{
		"name": "site-ops", "scope": "site", "site_id": siteA.ID,
	}, auth)
	expectStatus(t, resp, data, 201)
	m := decode(t, data)
	siteToken, _ := m["token"].(string)
	if !strings.HasPrefix(siteToken, "vak_") {
		t.Fatalf("expected vak_ token once, got %s", data)
	}
	keyObj := m["api_key"].(map[string]any)
	siteKeyID := keyObj["id"].(string)
	if _, ok := keyObj["token_hash"]; ok || strings.Contains(string(data), "token_hash") {
		t.Fatalf("token hash must not be returned: %s", data)
	}
	resp, data = a.json("GET", "/api/v1/admin/api-keys", nil, nil)
	expectStatus(t, resp, data, 200)
	if strings.Contains(string(data), siteToken) || strings.Contains(string(data), "token_hash") {
		t.Fatalf("list leaked token material: %s", data)
	}

	// Site scope: list is filtered, matching site paths allowed, others denied.
	resp, data = a.doWith(a.pub, "GET", "/api/v1/admin/sites", "", nil, bearer(siteToken))
	expectStatus(t, resp, data, 200)
	sites := decode(t, data)["sites"].([]any)
	if len(sites) != 1 || sites[0].(map[string]any)["id"] != siteA.ID {
		t.Fatalf("site-scoped key must only list its site: %s", data)
	}
	resp, data = a.doWith(a.pub, "GET", "/api/v1/admin/sites/"+siteA.ID, "", nil, bearer(siteToken))
	expectStatus(t, resp, data, 200)
	resp, data = a.doWith(a.pub, "GET", "/api/v1/admin/sites/"+siteB.ID, "", nil, bearer(siteToken))
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "scope_forbidden" {
		t.Fatalf("expected scope_forbidden: %s", data)
	}
	resp, data = a.doWith(a.pub, "GET", "/api/v1/admin/analytics", "", nil, bearer(siteToken))
	expectStatus(t, resp, data, 403)
	// Site mutations for the matching site are allowed with bearer auth (no CSRF).
	resp, data = a.doWith(a.pub, "POST", "/api/v1/admin/sites/"+siteA.ID+"/keys/rotate", "", nil, bearer(siteToken))
	expectStatus(t, resp, data, 201)

	// Read scope: GET only.
	resp, data = a.json("POST", "/api/v1/admin/api-keys", map[string]any{"name": "read", "scope": "read"}, auth)
	expectStatus(t, resp, data, 201)
	readToken := decode(t, data)["token"].(string)
	resp, data = a.doWith(a.pub, "GET", "/api/v1/admin/sites", "", nil, bearer(readToken))
	expectStatus(t, resp, data, 200)
	resp, data = a.doWith(a.pub, "POST", "/api/v1/admin/sites", "application/json", []byte(`{"name":"read-denied"}`), bearer(readToken))
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "scope_forbidden" {
		t.Fatalf("expected scope_forbidden: %s", data)
	}

	// Full scope: acts like an admin session without CSRF.
	resp, data = a.json("POST", "/api/v1/admin/api-keys", map[string]any{"name": "full", "scope": "full"}, auth)
	expectStatus(t, resp, data, 201)
	fullToken := decode(t, data)["token"].(string)
	resp, data = a.doWith(a.pub, "POST", "/api/v1/admin/sites", "application/json", []byte(`{"name":"bearer-created"}`), bearer(fullToken))
	expectStatus(t, resp, data, 201)

	// last_used_at is persisted when bearer keys authenticate and list is readable via session.
	resp, data = a.json("GET", "/api/v1/admin/api-keys", nil, nil)
	expectStatus(t, resp, data, 200)
	usedFound := false
	for _, raw := range decode(t, data)["api_keys"].([]any) {
		item := raw.(map[string]any)
		if item["id"] == siteKeyID {
			if _, ok := item["last_used_at"]; ok {
				usedFound = true
			}
		}
	}
	if !usedFound {
		t.Fatalf("expected site key last_used_at to be recorded: %s", data)
	}

	// Revoke the read key using the admin session; revoked bearer is rejected.
	// Locate the read key id via list.
	resp, data = a.json("GET", "/api/v1/admin/api-keys", nil, nil)
	expectStatus(t, resp, data, 200)
	var readKeyID string
	for _, raw := range decode(t, data)["api_keys"].([]any) {
		item := raw.(map[string]any)
		if item["name"] == "read" {
			readKeyID = item["id"].(string)
		}
	}
	if readKeyID == "" {
		t.Fatal("read key missing from list")
	}
	resp, data = a.json("DELETE", "/api/v1/admin/api-keys/"+readKeyID, nil, auth)
	expectStatus(t, resp, data, 204)
	resp, data = a.doWith(a.pub, "GET", "/api/v1/admin/sites", "", nil, bearer(readToken))
	expectStatus(t, resp, data, 401)

	// Revoke site key; bearer is rejected afterwards.
	resp, data = a.json("DELETE", "/api/v1/admin/api-keys/"+siteKeyID, nil, auth)
	expectStatus(t, resp, data, 204)
	resp, data = a.doWith(a.pub, "GET", "/api/v1/admin/sites/"+siteA.ID, "", nil, bearer(siteToken))
	expectStatus(t, resp, data, 401)

	// Audit events recorded without token material.
	for _, ev := range []string{"admin.api_key_created", "admin.api_key_revoked"} {
		entries, err := a.store.ListAudit(context.Background(), "", ev, 50)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 0 {
			t.Fatalf("expected audit event %s", ev)
		}
		for _, e := range entries {
			if strings.Contains(e.Message+e.SiteID+string(e.Data), siteToken) || strings.Contains(string(e.Data), readToken) {
				t.Fatalf("audit entry leaked api key token: %+v", e)
			}
		}
	}
}

func TestWebhooksDeliverySignatureAndAudit(t *testing.T) {
	type received struct {
		headers http.Header
		body    []byte
	}
	got := make(chan received, 4)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		got <- received{headers: r.Header.Clone(), body: buf[:n]}
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "webhook-site", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}

	resp, data := a.json("POST", "/api/v1/admin/webhooks", map[string]any{
		"site_id": site.ID, "url": hookSrv.URL + "/hook", "events": []string{"traffic.mode_changed"},
	}, auth)
	expectStatus(t, resp, data, 201)
	m := decode(t, data)
	secret, _ := m["secret"].(string)
	if !strings.HasPrefix(secret, "whsec_") {
		t.Fatalf("expected webhook signing secret once: %s", data)
	}
	wh := m["webhook"].(map[string]any)
	whID := wh["id"].(string)
	if _, leaked := wh["secret"]; leaked {
		t.Fatalf("webhook object must not include secret: %s", data)
	}

	// Invalid event types and URLs are rejected.
	resp, data = a.json("POST", "/api/v1/admin/webhooks", map[string]any{"url": hookSrv.URL, "events": []string{"nope"}}, auth)
	expectStatus(t, resp, data, 422)
	resp, data = a.json("POST", "/api/v1/admin/webhooks", map[string]any{"url": "ftp://example.com/x"}, auth)
	expectStatus(t, resp, data, 422)

	resp, data = a.json("GET", "/api/v1/admin/webhooks?site_id="+site.ID, nil, nil)
	expectStatus(t, resp, data, 200)
	if strings.Contains(string(data), secret) {
		t.Fatalf("webhook list leaked secret: %s", data)
	}

	// Trigger traffic.mode_changed through the engine audit hook.
	resp, data = a.json("PUT", "/api/v1/admin/sites/"+site.ID+"/traffic", map[string]any{"mode": "guarded"}, auth)
	expectStatus(t, resp, data, 200)

	var rec received
	select {
	case rec = <-got:
	case <-time.After(3 * time.Second):
		t.Fatal("webhook was not delivered")
	}
	if rec.headers.Get("Verity-Event") != "traffic.mode_changed" {
		t.Fatalf("unexpected Verity-Event: %q", rec.headers.Get("Verity-Event"))
	}
	var ts, v1 string
	for _, part := range strings.Split(rec.headers.Get("Verity-Signature"), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			v1 = v
		}
	}
	if ts == "" || v1 == "" {
		t.Fatalf("malformed Verity-Signature: %q", rec.headers.Get("Verity-Signature"))
	}
	if want := pq.MAC([]byte(secret), ts+"."+string(rec.body)); want != v1 {
		t.Fatalf("signature mismatch: got %s want %s", v1, want)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.body, &payload); err != nil {
		t.Fatalf("invalid webhook JSON: %v (%s)", err, rec.body)
	}
	if payload["event"] != "traffic.mode_changed" || payload["site_id"] != site.ID {
		t.Fatalf("unexpected webhook payload: %s", rec.body)
	}

	resp, data = a.json("DELETE", "/api/v1/admin/webhooks/"+whID, nil, auth)
	expectStatus(t, resp, data, 204)
	resp, data = a.json("GET", "/api/v1/admin/webhooks", nil, nil)
	expectStatus(t, resp, data, 200)
	if len(decode(t, data)["webhooks"].([]any)) != 0 {
		t.Fatalf("expected empty webhook list: %s", data)
	}
	entries, err := a.store.ListAudit(context.Background(), "", "webhook.created", 10)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected webhook.created audit: %v %v", entries, err)
	}
}

func TestShareLinksAndExports(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "share-site", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}
	now := time.Now().UTC()
	if err := a.store.InsertAudit(context.Background(), &domain.AuditLog{
		TS: now, SiteID: site.ID, Actor: "test", Event: "test.event", Level: "info", Message: "hello", Data: json.RawMessage(`{"k":1}`),
	}); err != nil {
		t.Fatal(err)
	}

	// Analytics share link.
	resp, data := a.json("POST", "/api/v1/admin/share-links", map[string]any{
		"site_id": site.ID, "scope": "analytics", "expires_in_seconds": 3600,
	}, auth)
	expectStatus(t, resp, data, 201)
	m := decode(t, data)
	anaToken := m["token"].(string)
	anaID := m["share_link"].(map[string]any)["id"].(string)
	if !strings.Contains(m["url"].(string), "/share/"+anaToken) {
		t.Fatalf("unexpected share url: %s", data)
	}
	resp, data = a.doWith(a.pub, "GET", "/share/"+anaToken, "", nil, nil)
	expectStatus(t, resp, data, 200)
	snap := decode(t, data)
	if snap["scope"] != "analytics" || snap["site_id"] != site.ID || snap["analytics"] == nil {
		t.Fatalf("unexpected analytics snapshot: %s", data)
	}
	resp, data = a.doWith(a.pub, "GET", "/share/"+anaToken+"?format=csv", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/csv") || !strings.Contains(string(data), "bucket,requests,verified") {
		t.Fatalf("unexpected analytics csv: ct=%q body=%s", resp.Header.Get("Content-Type"), data)
	}

	// Audit share link.
	resp, data = a.json("POST", "/api/v1/admin/share-links", map[string]any{"site_id": site.ID, "scope": "audit"}, auth)
	expectStatus(t, resp, data, 201)
	auditToken := decode(t, data)["token"].(string)
	resp, data = a.doWith(a.pub, "GET", "/share/"+auditToken, "", nil, nil)
	expectStatus(t, resp, data, 200)
	auditSnap := decode(t, data)
	if auditSnap["scope"] != "audit" || len(auditSnap["audit"].([]any)) == 0 {
		t.Fatalf("unexpected audit snapshot: %s", data)
	}
	resp, data = a.doWith(a.pub, "GET", "/share/"+auditToken+"?format=csv", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/csv") || !strings.Contains(string(data), "test.event") {
		t.Fatalf("unexpected audit csv: %s", data)
	}

	// Expired links are rejected; revoked links disappear.
	expired := "expired-share-token"
	if err := a.store.CreateShareLink(context.Background(), &domain.ShareLink{
		ID: "shr_expired", SiteID: site.ID, TokenHash: token.Hash(expired), Scope: "analytics",
		ExpiresAt: now.Add(-time.Minute), CreatedAt: now.Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	resp, data = a.doWith(a.pub, "GET", "/share/"+expired, "", nil, nil)
	expectStatus(t, resp, data, 404)
	resp, data = a.json("DELETE", "/api/v1/admin/share-links/"+anaID, nil, auth)
	expectStatus(t, resp, data, 204)
	resp, data = a.doWith(a.pub, "GET", "/share/"+anaToken, "", nil, nil)
	expectStatus(t, resp, data, 404)
	resp, data = a.json("GET", "/api/v1/admin/share-links?site_id="+site.ID, nil, nil)
	expectStatus(t, resp, data, 200)
	if strings.Contains(string(data), "token_hash") {
		t.Fatalf("share link list leaked token hash: %s", data)
	}

	// Admin exports.
	resp, data = a.json("GET", "/api/v1/admin/analytics/export?site_id="+site.ID+"&range=24h&format=csv", nil, nil)
	expectStatus(t, resp, data, 200)
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/csv") || !strings.Contains(string(data), "requests,verified,failed") {
		t.Fatalf("unexpected analytics export: %s", data)
	}
	resp, data = a.json("GET", "/api/v1/admin/analytics/export?range=7d&format=ndjson", nil, nil)
	expectStatus(t, resp, data, 200)
	if !strings.Contains(resp.Header.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("unexpected ndjson content type: %q", resp.Header.Get("Content-Type"))
	}
	resp, data = a.json("GET", "/api/v1/admin/audit/export?site_id="+site.ID+"&event=test.event", nil, nil)
	expectStatus(t, resp, data, 200)
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/csv") || !strings.Contains(string(data), "hello") {
		t.Fatalf("unexpected audit export: %s", data)
	}
	resp, data = a.json("GET", "/api/v1/admin/audit/events?site_id="+site.ID+"&format=csv", nil, nil)
	expectStatus(t, resp, data, 200)
	if !strings.Contains(string(data), "test.event") {
		t.Fatalf("unexpected audit events csv: %s", data)
	}
	resp, data = a.json("GET", "/api/v1/admin/audit/events?site_id="+site.ID, nil, nil)
	expectStatus(t, resp, data, 200)
	if len(decode(t, data)["events"].([]any)) == 0 {
		t.Fatalf("expected audit events json: %s", data)
	}

	// Global config export is redacted.
	resp, data = a.json("GET", "/api/v1/admin/config/export", nil, nil)
	expectStatus(t, resp, data, 200)
	if strings.Contains(string(data), testAdminPassword) || (a.cfg.Admin.PasswordHash != "" && strings.Contains(string(data), a.cfg.Admin.PasswordHash)) {
		t.Fatalf("config export leaked credential material: %s", data)
	}

	// Site config bundle export/import round-trip.
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID+"/config/export", nil, nil)
	expectStatus(t, resp, data, 200)
	exported := decode(t, data)
	cfgMap, ok := exported["config"].(map[string]any)
	if !ok {
		t.Fatalf("missing exported config: %s", data)
	}
	widget := cfgMap["widget"].(map[string]any)
	widget["radius"] = float64(7)
	resp, data = a.json("POST", "/api/v1/admin/sites/"+site.ID+"/config/import", map[string]any{"config": cfgMap}, auth)
	expectStatus(t, resp, data, 200)
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID, nil, nil)
	expectStatus(t, resp, data, 200)
	gotRadius := decode(t, data)["config"].(map[string]any)["widget"].(map[string]any)["radius"].(float64)
	if gotRadius != 7 {
		t.Fatalf("imported radius = %v, want 7", gotRadius)
	}
	// Unknown config keys are rejected.
	resp, data = a.json("POST", "/api/v1/admin/sites/"+site.ID+"/config/import", map[string]any{
		"config": map[string]any{"widget": map[string]any{"bogus": true}},
	}, auth)
	expectStatus(t, resp, data, 422)
}

func TestAdminAccountsReport(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "account-site", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}
	report := func(body map[string]any) (int, map[string]any, []byte) {
		resp, data := a.json("POST", "/api/v1/admin/accounts/report", body, auth)
		var out map[string]any
		if resp.StatusCode == 200 {
			out = decode(t, data)
		}
		return resp.StatusCode, out, data
	}
	base := func(account string, flags []string) map[string]any {
		return map[string]any{
			"site_id": site.ID, "action": "login", "account_id": account,
			"ip": "203.0.113.9", "user_agent": "TestBrowser/1", "risk_flags": flags,
		}
	}
	status, out, data := report(base("user-allow@example.com", nil))
	if status != 200 || out["verdict"] != "allow" {
		t.Fatalf("expected allow: %d %s", status, data)
	}
	hash1 := out["account_hash"].(string)
	if hash1 == "" || hash1 == "user-allow@example.com" {
		t.Fatalf("account hash must be keyed and not the raw id: %s", data)
	}
	if reasons := out["reasons"].([]any); len(reasons) == 0 || reasons[0] != "no_risk_flags" {
		t.Fatalf("unexpected allow reasons: %s", data)
	}
	status, out, data = report(base("user-challenge@example.com", []string{"disposable_email", "new_device"}))
	if status != 200 || out["verdict"] != "challenge" {
		t.Fatalf("expected challenge: %d %s", status, data)
	}
	status, out, data = report(base("user-deny@example.com", []string{"credential_stuffing", "spraying"}))
	if status != 200 || out["verdict"] != "deny" {
		t.Fatalf("expected deny: %d %s", status, data)
	}
	if strings.Contains(string(data), "locked") {
		t.Fatalf("account reports must never auto-lock: %s", data)
	}

	// Re-reporting the same account upserts rather than duplicating.
	second := base("user-allow@example.com", []string{"impossible_travel"})
	second["action"] = "signup"
	status, out, data = report(second)
	if status != 200 || out["verdict"] != "challenge" || out["account_hash"] != hash1 {
		t.Fatalf("upsert report mismatch: %d %s", status, data)
	}
	resp, data := a.json("GET", "/api/v1/admin/accounts?site_id="+site.ID, nil, nil)
	expectStatus(t, resp, data, 200)
	accounts := decode(t, data)["accounts"].([]any)
	if len(accounts) != 3 {
		t.Fatalf("expected 3 accounts after upsert, got %d: %s", len(accounts), data)
	}
	found := false
	for _, raw := range accounts {
		acc := raw.(map[string]any)
		if acc["account_hash"] == hash1 {
			found = true
			if len(acc["flags"].([]any)) != 1 || acc["flags"].([]any)[0] != "impossible_travel" {
				t.Fatalf("flags not updated on upsert: %s", data)
			}
		}
	}
	if !found {
		t.Fatalf("account not listed after upsert: %s", data)
	}

	// Validation.
	bad := base("user-x", []string{"BAD FLAG"})
	status, _, data = report(bad)
	if status != 422 {
		t.Fatalf("expected 422 for invalid flag, got %d: %s", status, data)
	}
	badAction := base("user-x", nil)
	badAction["action"] = "delete"
	status, _, _ = report(badAction)
	if status != 422 {
		t.Fatalf("expected 422 for invalid action, got %d", status)
	}
}

func TestAdminFormProxyConfigAndPrechecks(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "form-site", map[string]any{"origins": []string{"https://app.example.com"}})
	auth := map[string]string{"X-CSRF-Token": csrf}

	// SSRF-y destinations are rejected at config time.
	for _, bad := range []string{"http://example.com/hook", "https://127.0.0.1/hook", "https://localhost/hook", "https://10.1.2.3/hook", "https://user:pass@example.com/hook"} {
		resp, data := a.json("PUT", "/api/v1/admin/sites/"+site.ID+"/form-proxy", map[string]any{"dest_url": bad}, auth)
		expectStatus(t, resp, data, 422)
	}
	resp, data := a.json("PUT", "/api/v1/admin/sites/"+site.ID+"/form-proxy", map[string]any{
		"dest_url": "https://hooks.example.com/form", "allowlist": []string{"hooks.example.com"},
	}, auth)
	expectStatus(t, resp, data, 200)
	dest := decode(t, data)["form_proxy"].(map[string]any)
	secret, _ := dest["forward_secret"].(string)
	if len(secret) < 16 {
		t.Fatalf("expected forward secret: %s", data)
	}
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID+"/form-proxy", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["form_proxy"].(map[string]any)["forward_secret"] != secret {
		t.Fatalf("forward secret should be stable on read: %s", data)
	}

	// Public form pre-checks: origin, size cap, missing token.
	formPath := "/api/v1/form/" + site.PublicKey
	resp, data = a.doWith(a.pub, "POST", formPath, "application/x-www-form-urlencoded", []byte("name=x&verity_token=abc"), map[string]string{"Origin": "https://evil.example"})
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "origin_not_allowed" {
		t.Fatalf("expected origin_not_allowed: %s", data)
	}
	resp, data = a.doWith(a.pub, "POST", formPath, "application/x-www-form-urlencoded", []byte("name=x"), map[string]string{"Origin": "https://app.example.com"})
	expectStatus(t, resp, data, 400)
	if errorCode(t, data) != "missing_token" {
		t.Fatalf("expected missing_token: %s", data)
	}
	huge := []byte("name=" + strings.Repeat("a", 70<<10))
	resp, data = a.doWith(a.pub, "POST", formPath, "application/x-www-form-urlencoded", huge, map[string]string{"Origin": "https://app.example.com"})
	expectStatus(t, resp, data, 413)

	resp, data = a.json("DELETE", "/api/v1/admin/sites/"+site.ID+"/form-proxy", nil, auth)
	expectStatus(t, resp, data, 204)
	resp, data = a.json("GET", "/api/v1/admin/sites/"+site.ID+"/form-proxy", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["form_proxy"] != nil {
		t.Fatalf("expected deleted form proxy: %s", data)
	}
}

func TestEdgeKeysAndTokenMinting(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "edge-site", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}

	resp, data := a.doWith(a.pub, "GET", "/api/v1/edge/keys", "", nil, nil)
	expectStatus(t, resp, data, 200)
	m := decode(t, data)
	pubKey, _ := m["public_key"].(string)
	if m["alg"] != "ML-DSA-65" || pubKey == "" {
		t.Fatalf("unexpected edge keys: %s", data)
	}
	resp, data = a.json("POST", "/api/v1/admin/sites/"+site.ID+"/edge-token", map[string]any{
		"sub": "user-1", "action": "checkout", "ttl_seconds": 600,
	}, auth)
	expectStatus(t, resp, data, 201)
	m = decode(t, data)
	raw, _ := m["token"].(string)
	if !strings.HasPrefix(raw, "edge_") {
		t.Fatalf("unexpected edge token: %s", data)
	}
	payloadPart, sigPart, ok := strings.Cut(strings.TrimPrefix(raw, "edge_"), ".")
	if !ok {
		t.Fatalf("malformed edge token: %s", raw)
	}
	payload, err := base64.RawURLEncoding.DecodeString(payloadPart)
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims["sub"] != "user-1" || claims["site"] != site.ID || claims["action"] != "checkout" || claims["aud"] != "edge" {
		t.Fatalf("unexpected claims: %s", payload)
	}
	if claims["exp"].(float64) <= claims["iat"].(float64) {
		t.Fatalf("bad token window: %s", payload)
	}
	if err := pq.VerifyEdgeSignature(pubKey, []byte(payloadPart), sigPart); err != nil {
		t.Fatalf("edge signature did not verify: %v", err)
	}
	resp, data = a.doWith(a.pub, "GET", "/api/v1/edge/keys", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["public_key"] != pubKey {
		t.Fatalf("edge key must persist: %s", data)
	}
}

func TestHealthProbes(t *testing.T) {
	a := newAPITest(t, nil)
	for _, path := range []string{"/health/live", "/health/ready", "/api/v1/health"} {
		resp, data := a.doWith(a.pub, "GET", path, "", nil, nil)
		expectStatus(t, resp, data, 200)
		if decode(t, data)["status"] != "ok" {
			t.Fatalf("%s: unexpected body %s", path, data)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: expected no-store", path)
		}
	}
	alias := "/v/" + a.engine.InstallAlias()
	for _, path := range []string{alias + "/health/live", alias + "/health/ready"} {
		resp, data := a.doWith(a.pub, "GET", path, "", nil, nil)
		expectStatus(t, resp, data, 200)
	}
}
