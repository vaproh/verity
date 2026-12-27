package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"image/color"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/engine"
)

func TestChangePasswordPolicyAndLoginBodyLimits(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) { c.Limits.AdminLoginPerMinute = 100 })
	csrf := a.login()
	auth := map[string]string{"X-CSRF-Token": csrf}

	weak := []struct {
		password string
		want     string
	}{
		{"short", "12–200"},
		{"alllowercaseonly", "two of"},
		{"another-admin-secret-1", "username"},
		{"password1234", "too common"},
		{strings.Repeat("a1", 101), "12–200"},
	}
	for _, tc := range weak {
		resp, data := a.json("POST", "/api/v1/admin/password", map[string]string{
			"current_password": testAdminPassword, "new_password": tc.password,
		}, auth)
		expectStatus(t, resp, data, 422)
		if errorCode(t, data) != "validation_failed" {
			t.Fatalf("password %q: expected validation_failed, got %s", tc.password, data)
		}
		if !strings.Contains(string(data), tc.want) {
			t.Fatalf("password %q: error should mention %q: %s", tc.password, tc.want, data)
		}
	}
	// Same as current is still rejected as before.
	resp, data := a.json("POST", "/api/v1/admin/password", map[string]string{
		"current_password": testAdminPassword, "new_password": testAdminPassword,
	}, auth)
	expectStatus(t, resp, data, 422)
	if !strings.Contains(string(data), "differ") {
		t.Fatalf("expected differ message: %s", data)
	}
	// Valid password change succeeds.
	resp, data = a.json("POST", "/api/v1/admin/password", map[string]string{
		"current_password": testAdminPassword, "new_password": "a-brand-new-password",
	}, auth)
	expectStatus(t, resp, data, 200)

	// Login rejects a >200 character password as invalid credentials before
	// running the password KDF (and never sets a cookie).
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{
		"username": "admin", "password": strings.Repeat("a1", 101),
	}, nil)
	expectStatus(t, resp, data, 401)
	if errorCode(t, data) != "invalid_credentials" || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("unexpected oversized password response: headers=%v body=%s", resp.Header, data)
	}
	// Oversized login body is bounded with 413.
	huge := []byte(`{"username":"admin","password":"` + strings.Repeat("x", 5000) + `"}`)
	resp, data = a.do("POST", "/api/v1/admin/login", "application/json", huge, nil)
	expectStatus(t, resp, data, 413)
	if errorCode(t, data) != "payload_too_large" {
		t.Fatalf("expected payload_too_large: %s", data)
	}
}

func TestAdminLoginLockout(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) { c.Limits.AdminLoginPerMinute = 100 })
	current := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	a.app.Admin.SetClockForTesting(func() time.Time { return current })

	fail := func() {
		t.Helper()
		resp, data := a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": "wrong-password"}, nil)
		expectStatus(t, resp, data, 401)
		if errorCode(t, data) != "invalid_credentials" {
			t.Fatalf("expected invalid_credentials: %s", data)
		}
	}

	// 9 failures followed by a success reset the consecutive counter.
	for i := 0; i < 9; i++ {
		fail()
	}
	resp, data := a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": testAdminPassword}, nil)
	expectStatus(t, resp, data, 200)
	for i := 0; i < 9; i++ {
		fail()
	}
	// The 10th consecutive failure returns 401 and starts the lockout.
	fail()
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": testAdminPassword}, nil)
	expectStatus(t, resp, data, 429)
	if errorCode(t, data) != "rate_limited" {
		t.Fatalf("expected rate_limited: %s", data)
	}
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("locked login must include Retry-After")
	}
	// Repeated attempts during the lockout do not flood the audit log.
	for i := 0; i < 3; i++ {
		resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": testAdminPassword}, nil)
		expectStatus(t, resp, data, 429)
	}
	entries, err := a.store.ListAudit(context.Background(), "", "auth.login_locked", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 throttled auth.login_locked audit entry, got %d", len(entries))
	}

	// Still locked just before 15 minutes, unlocked after.
	current = current.Add(14 * time.Minute)
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": testAdminPassword}, nil)
	expectStatus(t, resp, data, 429)
	current = current.Add(2 * time.Minute)
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": testAdminPassword}, nil)
	expectStatus(t, resp, data, 200)
}

func TestAdminSessionIdleTimeout(t *testing.T) {
	a := newAPITest(t, nil)
	current := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	a.app.Admin.SetClockForTesting(func() time.Time { return current })
	a.login()

	// Authenticated requests slide the idle deadline.
	resp, data := a.json("GET", "/api/v1/admin/me", nil, nil)
	expectStatus(t, resp, data, 200)
	current = current.Add(29 * time.Minute)
	resp, data = a.json("GET", "/api/v1/admin/me", nil, nil)
	expectStatus(t, resp, data, 200)
	current = current.Add(29 * time.Minute)
	resp, data = a.json("GET", "/api/v1/admin/me", nil, nil)
	expectStatus(t, resp, data, 200)

	// More than 30 minutes idle expires the session with 401.
	current = current.Add(31 * time.Minute)
	resp, data = a.json("GET", "/api/v1/admin/me", nil, nil)
	expectStatus(t, resp, data, 401)
	if errorCode(t, data) != "unauthorized" {
		t.Fatalf("expected unauthorized: %s", data)
	}
	resp, data = a.json("GET", "/api/v1/admin/me", nil, nil)
	expectStatus(t, resp, data, 401)
}

func TestAdminLoginChallengeFlow(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) { c.Limits.AdminLoginPerMinute = 100 })
	ctx := context.Background()

	// Disabled by default; login/config is public, no-store and reveals only the flag/key.
	resp, data := a.do("GET", "/api/v1/admin/login/config", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("login config must be no-store: %q", resp.Header.Get("Cache-Control"))
	}
	cfg := decode(t, data)
	if cfg["challenge_required"] != false || cfg["sitekey"] != "" || len(cfg) != 2 {
		t.Fatalf("unexpected disabled login config: %s", data)
	}

	csrf := a.login()
	auth := map[string]string{"X-CSRF-Token": csrf}
	normal := a.createSite(csrf, "Normal Site", nil)
	resp, data = a.pubJSON("POST", "/api/v1/challenges", chromePayload(normal.PublicKey), chromeHeaders(""))
	expectStatus(t, resp, data, 200)

	resp, data = a.json("GET", "/api/v1/admin/security", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["posture"].(map[string]any)["login_challenge_enabled"] != false {
		t.Fatalf("challenge should start disabled: %s", data)
	}

	// Enabling requires CSRF.
	resp, data = a.json("POST", "/api/v1/admin/security/login-challenge", map[string]any{"enabled": true}, nil)
	expectStatus(t, resp, data, 403)
	resp, data = a.json("POST", "/api/v1/admin/security/login-challenge", map[string]any{"enabled": true}, auth)
	expectStatus(t, resp, data, 200)
	enabledResp := decode(t, data)
	if enabledResp["login_challenge_enabled"] != true {
		t.Fatalf("expected enabled response: %s", data)
	}
	internalKey, _ := enabledResp["sitekey"].(string)
	if !strings.HasPrefix(internalKey, "pub_") {
		t.Fatalf("expected internal sitekey, got %q", internalKey)
	}

	resp, data = a.do("GET", "/api/v1/admin/login/config", "", nil, nil)
	expectStatus(t, resp, data, 200)
	cfg = decode(t, data)
	if cfg["challenge_required"] != true || cfg["sitekey"] != internalKey || len(cfg) != 2 {
		t.Fatalf("unexpected enabled login config: %s", data)
	}
	// Public site config still works for the internal key.
	resp, data = a.do("GET", "/api/v1/sites/"+internalKey+"/config", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["widget"] == nil {
		t.Fatalf("internal public config missing widget: %s", data)
	}

	// The internal site is hidden from listings and normal admin site routes.
	internalID, err := a.store.GetMeta(ctx, engine.MetaAdminLoginSiteID)
	if err != nil || internalID == "" {
		t.Fatalf("missing internal site meta: %q err=%v", internalID, err)
	}
	wantThresholds := domain.RiskThresholds{PassiveApprove: 1, Monitor: 2, Challenge: 9, Strong: 90}
	checkInternalPolicy := func(step string) {
		t.Helper()
		site, scfg, serr := a.store.GetSiteWithConfig(ctx, internalID)
		if serr != nil || !site.Internal || scfg.Risk.Thresholds != wantThresholds || !scfg.Challenge.PassiveApproval {
			t.Fatalf("%s: internal site policy not strict: site=%+v cfg=%+v err=%v", step, site, scfg, serr)
		}
	}
	checkInternalPolicy("fresh enable")
	// Existing deployments created the internal site with the old default policy.
	// Both upgrade paths must repair it: lazily while already enabled, and on a
	// disable/enable toggle (which used to fail because UpdateSite hides internal sites).
	oldCfg := domain.DefaultSiteConfig()
	if err := a.store.UpdateSiteConfig(ctx, internalID, &oldCfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, data = a.do("GET", "/api/v1/admin/login/config", "", nil, nil)
	expectStatus(t, resp, data, 200)
	checkInternalPolicy("lazy upgrade while enabled")
	if err := a.store.UpdateSiteConfig(ctx, internalID, &oldCfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, data = a.json("POST", "/api/v1/admin/security/login-challenge", map[string]any{"enabled": false}, auth)
	expectStatus(t, resp, data, 200)
	resp, data = a.json("POST", "/api/v1/admin/security/login-challenge", map[string]any{"enabled": true}, auth)
	expectStatus(t, resp, data, 200)
	checkInternalPolicy("toggle upgrade")

	resp, data = a.json("GET", "/api/v1/admin/sites", nil, nil)
	expectStatus(t, resp, data, 200)
	sites := decode(t, data)["sites"].([]any)
	if len(sites) != 1 || sites[0].(map[string]any)["id"] != normal.ID {
		t.Fatalf("internal site leaked into site list: %s", data)
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/admin/sites/" + internalID, nil},
		{"PATCH", "/api/v1/admin/sites/" + internalID, map[string]any{"name": "X"}},
		{"DELETE", "/api/v1/admin/sites/" + internalID, nil},
		{"GET", "/api/v1/admin/sites/" + internalID + "/keys", nil},
		{"POST", "/api/v1/admin/sites/" + internalID + "/keys/rotate", nil},
		{"GET", "/api/v1/admin/analytics?site_id=" + internalID + "&range=24h", nil},
		{"GET", "/api/v1/admin/risk/decisions?site_id=" + internalID, nil},
	} {
		resp, data = a.json(tc.method, tc.path, tc.body, auth)
		expectStatus(t, resp, data, 404)
	}
	// Internal site assets are unreachable through the asset API too.
	resp, data = a.json("GET", "/api/v1/admin/assets?site_id="+internalID+"&scope=site", nil, auth)
	expectStatus(t, resp, data, 404)
	ct, body := multipartBody(t, map[string]string{"site_id": internalID, "category": "animals"}, "file", "x.png", solidPNG(t, 40, 40, color.RGBA{1, 2, 3, 255}))
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 404)

	resp, data = a.json("GET", "/api/v1/admin/security", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["posture"].(map[string]any)["login_challenge_enabled"] != true {
		t.Fatalf("posture should report enabled challenge: %s", data)
	}

	// Create an internal admin_login challenge. A fresh browser-shaped visitor
	// gets an interactive challenge (not a passive token) on the internal site.
	internalPayload := chromePayload(internalKey)
	internalPayload["action"] = "admin_login"
	internalPayload["preferred_type"] = "arithmetic"
	resp, data = a.pubJSON("POST", "/api/v1/challenges", internalPayload, chromeHeaders(""))
	expectStatus(t, resp, data, 200)
	internalResp := decode(t, data)
	if internalResp["status"] != "challenge" {
		t.Fatalf("expected an interactive challenge for admin login, got: %s", data)
	}
	internalToken := solveArithmetic(t, a, internalResp)
	// A returning verified session scores 0 and stays passive on the internal site.
	returning := chromePayload(internalKey)
	returning["action"] = "admin_login"
	returning["session"] = internalResp["session"].(string)
	resp, data = a.pubJSON("POST", "/api/v1/challenges", returning, chromeHeaders(""))
	expectStatus(t, resp, data, 200)
	if rm := decode(t, data); rm["status"] != "verified" {
		t.Fatalf("returning verified session should pass passively on internal site: %s", data)
	}
	// Analytics all-sites totals still exclude the internal challenge.
	resp, data = a.json("GET", "/api/v1/admin/analytics?range=24h", nil, nil)
	expectStatus(t, resp, data, 200)
	var an struct {
		Totals struct {
			Requests int `json:"requests"`
		} `json:"totals"`
		TopActions []struct {
			Action string `json:"action"`
		} `json:"top_actions"`
	}
	if err := json.Unmarshal(data, &an); err != nil {
		t.Fatal(err)
	}
	if an.Totals.Requests != 1 {
		t.Fatalf("internal site challenge leaked into analytics totals: %s", data)
	}
	for _, a := range an.TopActions {
		if a.Action == "admin_login" {
			t.Fatalf("internal admin_login action leaked into analytics: %s", data)
		}
	}

	// Log out and verify sign-in requires a token.
	resp, data = a.json("POST", "/api/v1/admin/logout", nil, auth)
	expectStatus(t, resp, data, 200)

	login := func(password, token string) (*http.Response, []byte) {
		t.Helper()
		body := map[string]string{"username": "admin", "password": password}
		if token != "" {
			body["verity_token"] = token
		}
		return a.json("POST", "/api/v1/admin/login", body, nil)
	}
	getToken := func(sitekey, action string) string {
		t.Helper()
		payload := chromePayload(sitekey)
		payload["action"] = action
		payload["preferred_type"] = "arithmetic"
		resp, data := a.pubJSON("POST", "/api/v1/challenges", payload, chromeHeaders(""))
		expectStatus(t, resp, data, 200)
		m := decode(t, data)
		switch m["status"] {
		case "verified":
			return m["token"].(string)
		case "challenge":
			return solveArithmetic(t, a, m)
		}
		t.Fatalf("unexpected challenge status for %s: %s", action, data)
		return ""
	}

	// Missing token → 403 challenge_required, no cookie.
	resp, data = login(testAdminPassword, "")
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "challenge_required" || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("expected challenge_required without cookie: headers=%v body=%s", resp.Header, data)
	}
	// Invalid token → 403 invalid_challenge.
	resp, data = login(testAdminPassword, "vfy_invalid")
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "invalid_challenge" {
		t.Fatalf("expected invalid_challenge: %s", data)
	}
	// Wrong action token (same internal site) → invalid_challenge.
	resp, data = login(testAdminPassword, getToken(internalKey, "signup"))
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "invalid_challenge" {
		t.Fatalf("wrong action should be invalid_challenge: %s", data)
	}
	// Token from a normal site → invalid_challenge.
	resp, data = login(testAdminPassword, getToken(normal.PublicKey, "admin_login"))
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "invalid_challenge" {
		t.Fatalf("wrong-site token should be invalid_challenge: %s", data)
	}
	// Wrong password consumes the token and stays 401; replaying it fails.
	resp, data = login("wrong-password", internalToken)
	expectStatus(t, resp, data, 401)
	if errorCode(t, data) != "invalid_credentials" || resp.Header.Get("Set-Cookie") != "" {
		t.Fatalf("wrong password should not set cookie: headers=%v body=%s", resp.Header, data)
	}
	resp, data = login(testAdminPassword, internalToken)
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "invalid_challenge" {
		t.Fatalf("consumed token replay should be invalid_challenge: %s", data)
	}

	// Fresh valid token signs in.
	validToken := getToken(internalKey, "admin_login")
	resp, data = login(testAdminPassword, validToken)
	expectStatus(t, resp, data, 200)
	if !strings.Contains(resp.Header.Get("Set-Cookie"), "verity_admin=") {
		t.Fatalf("successful challenge login should set cookie: %v", resp.Header)
	}
	loginCSRF, _ := decode(t, data)["csrf_token"].(string)
	if loginCSRF == "" {
		t.Fatalf("missing csrf after login: %s", data)
	}
	resp, data = a.json("POST", "/api/v1/admin/logout", nil, map[string]string{"X-CSRF-Token": loginCSRF})
	expectStatus(t, resp, data, 200)
	// Replaying the consumed token after logout is rejected.
	resp, data = login(testAdminPassword, validToken)
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "invalid_challenge" {
		t.Fatalf("replay after logout should be invalid_challenge: %s", data)
	}

	// Sign in again, then disable the challenge.
	resp, data = login(testAdminPassword, getToken(internalKey, "admin_login"))
	expectStatus(t, resp, data, 200)
	loginCSRF, _ = decode(t, data)["csrf_token"].(string)
	loginAuth := map[string]string{"X-CSRF-Token": loginCSRF}
	resp, data = a.json("POST", "/api/v1/admin/security/login-challenge", map[string]any{"enabled": false}, loginAuth)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["login_challenge_enabled"] != false {
		t.Fatalf("expected disabled: %s", data)
	}
	resp, data = a.do("GET", "/api/v1/admin/login/config", "", nil, nil)
	expectStatus(t, resp, data, 200)
	cfg = decode(t, data)
	if cfg["challenge_required"] != false || cfg["sitekey"] != "" {
		t.Fatalf("expected disabled login config: %s", data)
	}
	resp, data = a.json("GET", "/api/v1/admin/sites", nil, nil)
	expectStatus(t, resp, data, 200)
	if len(decode(t, data)["sites"].([]any)) != 1 {
		t.Fatalf("internal site leaked after disable: %s", data)
	}

	// Disabled flow: password alone signs in.
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": "a-brand-new-password"}, nil)
	expectStatus(t, resp, data, 401) // password was not changed in this test
	resp, data = login(testAdminPassword, "")
	expectStatus(t, resp, data, 200)

	// Audit trail records both toggle changes.
	audit, err := a.store.ListAudit(ctx, "", "admin.login_challenge_updated", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(audit) != 4 {
		t.Fatalf("expected 4 login challenge audit entries (enable, upgrade toggle off/on, disable), got %d", len(audit))
	}
}

// solveArithmetic answers an arithmetic challenge created via the public API
// and returns the resulting verification token.
func solveArithmetic(t *testing.T, a *apiTest, m map[string]any) string {
	t.Helper()
	ch, ok := m["challenge"].(map[string]any)
	if !ok || ch["type"] != "arithmetic" {
		t.Fatalf("expected an arithmetic challenge, got: %v", m)
	}
	payload, _ := ch["payload"].(map[string]any)
	expr, _ := payload["expression"].(string)
	parts := strings.Fields(expr)
	if len(parts) != 3 {
		t.Fatalf("unexpected arithmetic expression %q", expr)
	}
	var x, y int
	if _, err := fmt.Sscanf(parts[0], "%d", &x); err != nil {
		t.Fatalf("unexpected arithmetic expression %q: %v", expr, err)
	}
	if _, err := fmt.Sscanf(parts[2], "%d", &y); err != nil {
		t.Fatalf("unexpected arithmetic expression %q: %v", expr, err)
	}
	var answer int
	switch parts[1] {
	case "+":
		answer = x + y
	case "-":
		answer = x - y
	case "*":
		answer = x * y
	default:
		t.Fatalf("unexpected arithmetic operator %q", parts[1])
	}
	session, _ := m["session"].(string)
	id, _ := ch["id"].(string)
	resp, data := a.json("POST", "/api/v1/challenges/"+id+"/verify",
		map[string]any{"answer": fmt.Sprintf("%d", answer)},
		map[string]string{"X-Verity-Session": session})
	expectStatus(t, resp, data, 200)
	solved := decode(t, data)
	if solved["status"] != "verified" {
		t.Fatalf("arithmetic verification failed: %s", data)
	}
	tok, _ := solved["token"].(string)
	if !strings.HasPrefix(tok, "vfy_") {
		t.Fatalf("missing token: %s", data)
	}
	return tok
}
