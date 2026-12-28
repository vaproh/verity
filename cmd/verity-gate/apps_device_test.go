package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/pq"
)

const testDeviceSecret = "device-secret-for-tests"

func signDeviceToken(t *testing.T, secret string, p devicePayload) string {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(raw)
	mac := pq.MACBytes([]byte(secret), deviceMACLabel+payloadB64)
	return deviceTokenPrefix + payloadB64 + "." + base64.RawURLEncoding.EncodeToString(mac)
}

type mockDeviceCheck struct {
	srv     *httptest.Server
	mu      sync.Mutex
	calls   []string
	respond func(token string) (int, string)
}

func newMockDeviceCheck(t *testing.T) *mockDeviceCheck {
	t.Helper()
	m := &mockDeviceCheck{}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != deviceCheckPath || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var body struct {
			Token string `json:"token"`
		}
		_ = json.Unmarshal(raw, &body)
		m.mu.Lock()
		m.calls = append(m.calls, body.Token)
		respond := m.respond
		m.mu.Unlock()
		status, out := http.StatusOK, `{"active":true}`
		if respond != nil {
			status, out = respond(body.Token)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, out)
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockDeviceCheck) Calls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string{}, m.calls...)
}

func newGateWithUpstreamServer(t *testing.T, upSrv *httptest.Server, modify func(*config)) *testEnv {
	t.Helper()
	mv := newMockVerity(t)
	target, err := url.Parse(upSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{
		Upstream:       target,
		Listen:         ":0",
		VerityURL:      mv.server.URL,
		SiteKey:        "pub_test",
		SecretKey:      "vsk_test",
		CookieSecret:   []byte("0123456789abcdef0123456789abcdef"),
		TTL:            300 * time.Second,
		Action:         "page",
		WidgetURL:      mv.server.URL + "/widget.js",
		APIBase:        mv.server.URL,
		DeviceSecret:   testDeviceSecret,
		DeviceCheckURL: "",
		DeviceCheckTTL: 30 * time.Second,
	}
	if modify != nil {
		modify(&cfg)
	}
	g, err := newGate(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("newGate: %v", err)
	}
	return &testEnv{cfg: cfg, handler: g, verity: mv}
}

func appForTest(modify func(*config), profile string, extraPaths ...string) func(*config) {
	return func(c *config) {
		c.DeviceSecret = testDeviceSecret
		c.Apps = []appConfig{{
			Host:           "app.example.com",
			Upstream:       c.Upstream.String(),
			Profile:        profile,
			ProtectedPaths: extraPaths,
		}}
		if modify != nil {
			modify(c)
		}
	}
}

func TestDeviceURLValidStripsPrefixAndRewritesLocation(t *testing.T) {
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Location", "web/")
			w.WriteHeader(http.StatusFound)
		case "/dir/page":
			w.Header().Set("Location", "../next?k=1")
			w.WriteHeader(http.StatusFound)
		case "/go":
			w.Header().Set("Location", "/x")
			w.WriteHeader(http.StatusFound)
		case "/abs":
			w.Header().Set("Location", "https://app.example.com/y?z=1")
			w.WriteHeader(http.StatusFound)
		case "/ext":
			w.Header().Set("Location", "https://other.example.org/z")
			w.WriteHeader(http.StatusFound)
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"path":"`+r.URL.Path+`"}`)
		}
	}))
	t.Cleanup(upSrv.Close)
	env := newGateWithUpstreamServer(t, upSrv, func(c *config) {
		c.Apps = []appConfig{{Host: "app.example.com", Upstream: c.Upstream.String(), Profile: "generic"}}
	})
	token := signDeviceToken(t, testDeviceSecret, devicePayload{
		ID: "dev1", Host: "app.example.com", Label: "phone", Exp: time.Now().Add(time.Hour).Unix(), Mode: "url",
	})
	rec := serve(env.handler, http.MethodPost, "http://app.example.com/d/"+token+"/api/login?x=1", `{}`, map[string]string{
		"Content-Type":    "application/json",
		"X-Verity-Device": "spoofed",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("device URL status = %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "verification required") {
		t.Fatalf("device URL was denied: %s", rec.Body.String())
	}

	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+token+"/go", "", nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/d/"+token+"/x" {
		t.Fatalf("root-relative Location = %q status=%d", rec.Header().Get("Location"), rec.Code)
	}
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+token, "", nil)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/d/"+token+"/web/" {
		t.Fatalf("relative Location without trailing slash = %q status=%d", rec.Header().Get("Location"), rec.Code)
	}
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+token+"/dir/page", "", nil)
	if rec.Header().Get("Location") != "/d/"+token+"/next?k=1" {
		t.Fatalf("nested relative Location = %q", rec.Header().Get("Location"))
	}
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+token+"/abs", "", nil)
	if rec.Header().Get("Location") != "https://app.example.com/d/"+token+"/y?z=1" {
		t.Fatalf("same-app absolute Location = %q", rec.Header().Get("Location"))
	}
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+token+"/ext", "", nil)
	if rec.Header().Get("Location") != "https://other.example.org/z" {
		t.Fatalf("external Location rewritten: %q", rec.Header().Get("Location"))
	}
	if got := redactDevicePath("/d/" + token + "/api/x"); got != "/d/redacted/api/x" {
		t.Fatalf("redactDevicePath = %q", got)
	}
}

func TestDeviceURLStripsPrefixUpstreamAndContextHeader(t *testing.T) {
	env := newTestGate(t, appForTest(nil, "generic"))
	token := signDeviceToken(t, testDeviceSecret, devicePayload{
		ID: "dev1", Host: "", Exp: time.Now().Add(time.Hour).Unix(), Mode: "url",
	})
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/d/"+token+"/api/items", "", map[string]string{
		"Accept":          "application/json",
		"X-Verity-Device": "spoofed",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	reqs := env.upstream.Requests()
	if len(reqs) != 1 || reqs[0].URI != "/api/items" {
		t.Fatalf("upstream requests = %+v", reqs)
	}
	if reqs[0].Header.Get("X-Verity-Device") != "" {
		t.Fatal("X-Verity-Device reached upstream")
	}
	if reqs[0].Header.Get("X-Verity-Gate") != decisionVerified {
		t.Errorf("X-Verity-Gate = %q, want verified", reqs[0].Header.Get("X-Verity-Gate"))
	}

	// Directly verify the request context flag and stripped URL path.
	req := httptest.NewRequest(http.MethodPost, "http://app.example.com/d/"+token+"/api/login?q=1", strings.NewReader("{}"))
	recW := httptest.NewRecorder()
	next, device, handled := env.handler.(*gate).applyDeviceToken(recW, req, time.Now())
	if handled || !device || next.URL.Path != "/api/login" || next.URL.RawQuery != "q=1" {
		t.Fatalf("applyDeviceToken path=%q query=%q device=%v handled=%v", next.URL.Path, next.URL.RawQuery, device, handled)
	}
	if next.Context().Value(gateDeviceKey) != true || next.Context().Value(gateDevicePrefKey) != "/d/"+token {
		t.Fatal("device context flags not set")
	}

	// Empty rest maps to "/".
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+token, "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("root device URL status = %d", rec.Code)
	}
	reqs = env.upstream.Requests()
	if len(reqs) != 2 || reqs[1].URI != "/" {
		t.Fatalf("root upstream URI = %+v", reqs)
	}
}

func TestDeviceTokenRejectionsAndRevocation(t *testing.T) {
	dc := newMockDeviceCheck(t)
	dc.respond = func(token string) (int, string) {
		if token == "revoked" {
			return http.StatusOK, `{"active":false}`
		}
		return http.StatusOK, `{"active":true}`
	}
	env := newTestGate(t, appForTest(func(c *config) {
		c.DeviceCheckURL = dc.srv.URL + deviceCheckPath
		c.DeviceCheckTTL = time.Minute
	}, "generic"))

	now := time.Now()
	expired := signDeviceToken(t, testDeviceSecret, devicePayload{ID: "d", Host: "app.example.com", Exp: now.Add(-time.Minute).Unix(), Mode: "url"})
	hostMismatch := signDeviceToken(t, testDeviceSecret, devicePayload{ID: "d", Host: "other.example.com", Exp: now.Add(time.Hour).Unix(), Mode: "url"})
	wrongMode := signDeviceToken(t, testDeviceSecret, devicePayload{ID: "d", Host: "app.example.com", Exp: now.Add(time.Hour).Unix(), Mode: "header"})
	badSig := signDeviceToken(t, "wrong-secret", devicePayload{ID: "d", Host: "app.example.com", Exp: now.Add(time.Hour).Unix(), Mode: "url"})
	valid := signDeviceToken(t, testDeviceSecret, devicePayload{ID: "d", Host: "app.example.com", Exp: now.Add(time.Hour).Unix(), Mode: "url"})

	for name, token := range map[string]string{
		"malformed": "not-a-token",
		"expired":   expired,
		"host":      hostMismatch,
		"mode":      wrongMode,
		"signature": badSig,
	} {
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/d/"+token+"/api/x", "", map[string]string{"Accept": "application/json"})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "verification_required") {
			t.Errorf("%s: status=%d body=%s", name, rec.Code, rec.Body.String())
		}
	}
	if env.upstream.Count() != 0 {
		t.Fatal("invalid device token reached upstream")
	}
	// Valid token hits the remote check once; repeated request is cached.
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/d/"+valid+"/api/x", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token status = %d body=%s", rec.Code, rec.Body.String())
	}
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+valid+"/api/x", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("cached valid token status = %d", rec.Code)
	}
	if len(dc.Calls()) != 1 {
		t.Fatalf("device check calls = %d, want 1 (cached)", len(dc.Calls()))
	}

	// Revoked token: active:false denies.
	dc.respond = func(token string) (int, string) { return http.StatusOK, `{"active":false}` }
	revoked := signDeviceToken(t, testDeviceSecret, devicePayload{ID: "revoked-id", Host: "app.example.com", Exp: now.Add(time.Hour).Unix(), Mode: "url"})
	// First prime? The mock responds false for all now, including "revoked".
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+revoked+"/api/x", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "verification_required") {
		t.Fatalf("revoked status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(dc.Calls()) != 2 {
		t.Fatalf("device check calls = %d, want 2", len(dc.Calls()))
	}

	// Non-200 and network error fail closed for new tokens.
	dc.respond = func(token string) (int, string) { return http.StatusInternalServerError, `{}` }
	fresh := signDeviceToken(t, testDeviceSecret, devicePayload{ID: "fresh", Host: "app.example.com", Exp: now.Add(time.Hour).Unix(), Mode: "url"})
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+fresh+"/api/x", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-200 device check status = %d", rec.Code)
	}
	dc.srv.Close()
	fresh2 := signDeviceToken(t, testDeviceSecret, devicePayload{ID: "fresh2", Host: "app.example.com", Exp: now.Add(time.Hour).Unix(), Mode: "url"})
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/d/"+fresh2+"/api/x", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("network-error device check status = %d", rec.Code)
	}
}

func TestDeviceHeaderTokenValidatedStrippedAndBypassesWall(t *testing.T) {
	env := newTestGate(t, appForTest(nil, "generic"))
	token := signDeviceToken(t, testDeviceSecret, devicePayload{
		ID: "dev1", Host: "app.example.com", Label: "native", Exp: time.Now().Add(time.Hour).Unix(), Mode: "header",
	})
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
		"Accept":          "text/html",
		"X-Verity-Device": token,
	})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "Verity.render") {
		t.Fatalf("device header wall bypass failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	reqs := env.upstream.Requests()
	if len(reqs) != 1 || reqs[0].Header.Get("X-Verity-Device") != "" {
		t.Fatalf("device header reached upstream or request missing: %+v", reqs)
	}
	if reqs[0].Header.Get("X-Verity-Gate") != decisionVerified {
		t.Errorf("X-Verity-Gate = %q", reqs[0].Header.Get("X-Verity-Gate"))
	}

	// Invalid header token is denied.
	rec = serve(env.handler, http.MethodPost, "http://app.example.com/api/login", `{}`, map[string]string{
		"Content-Type":    "application/json",
		"X-Verity-Device": "vd_bad.sig",
	})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "verification_required") {
		t.Fatalf("invalid header token status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Header token with url mode is rejected for header presentation.
	urlMode := signDeviceToken(t, testDeviceSecret, devicePayload{
		ID: "dev2", Host: "app.example.com", Exp: time.Now().Add(time.Hour).Unix(), Mode: "url",
	})
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
		"Accept":          "text/html",
		"X-Verity-Device": urlMode,
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mode mismatch header token status = %d", rec.Code)
	}
}

func TestDeviceBypassesLoginProtection(t *testing.T) {
	env := newTestGate(t, appForTest(nil, "generic"))
	token := signDeviceToken(t, testDeviceSecret, devicePayload{
		ID: "dev1", Host: "app.example.com", Exp: time.Now().Add(time.Hour).Unix(), Mode: "url",
	})
	rec := serve(env.handler, http.MethodPost, "http://app.example.com/d/"+token+"/api/login", `{}`, map[string]string{
		"Content-Type": "application/json",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("device URL login status = %d body=%s", rec.Code, rec.Body.String())
	}
	reqs := env.upstream.Requests()
	if len(reqs) != 1 || reqs[0].URI != "/api/login" {
		t.Fatalf("upstream = %+v", reqs)
	}
	headerTok := signDeviceToken(t, testDeviceSecret, devicePayload{
		ID: "dev2", Host: "app.example.com", Exp: time.Now().Add(time.Hour).Unix(), Mode: "header",
	})
	rec = serve(env.handler, http.MethodPost, "http://app.example.com/api/login", `{}`, map[string]string{
		"Content-Type":    "application/json",
		"X-Verity-Device": headerTok,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("device header login status = %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLoginProtectionProfiles(t *testing.T) {
	type tc struct {
		profile  string
		method   string
		path     string
		extra    []string
		htmlWall bool
	}
	cases := []tc{
		{profile: "generic", method: http.MethodPost, path: "/api/login"},
		{profile: "generic", method: http.MethodPost, path: "/users/signup"},
		{profile: "generic", method: http.MethodPost, path: "/admin/login"},
		{profile: "generic", method: http.MethodPost, path: "/custom/onboard", extra: []string{"/custom/"}},
		{profile: "generic", method: http.MethodGet, path: "/custom/onboard", extra: []string{"/custom/"}},
		{profile: "jellyfin", method: http.MethodPost, path: "/Users/AuthenticateByName"},
		{profile: "jellyfin", method: http.MethodPost, path: "/Users/Register"},
		{profile: "jellyfin", method: http.MethodPost, path: "/QuickConnect/Authorize"},
		{profile: "gitea", method: http.MethodPost, path: "/user/login"},
		{profile: "gitea", method: http.MethodGet, path: "/install", htmlWall: true},
		{profile: "gitea", method: http.MethodPost, path: "/user/logout"},
		{profile: "gitea", method: http.MethodPost, path: "/api/v1/users/bob/tokens"},
	}
	for _, c := range cases {
		name := c.profile + " " + c.method + " " + c.path
		t.Run(name, func(t *testing.T) {
			env := newTestGate(t, appForTest(nil, c.profile, c.extra...))
			headers := map[string]string{"Accept": "application/json"}
			if c.htmlWall {
				headers["Accept"] = "text/html"
			}
			rec := serve(env.handler, c.method, "http://app.example.com"+c.path, "", headers)
			if c.htmlWall {
				if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Verity.render") {
					t.Fatalf("browser HTML navigation should wall: status=%d body=%s", rec.Code, rec.Body.String())
				}
				return
			}
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", rec.Header().Get("Cache-Control"))
			}
			var body struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Error.Code != "verification_required" || body.Error.Message != "verification required" {
				t.Fatalf("body = %s err=%v", rec.Body.String(), err)
			}
			if env.upstream.Count() != 0 {
				t.Fatal("protected login reached upstream without verification")
			}
		})
	}
}

func TestLoginProtectionWithGateCookieAndJellyfinQuickConnect(t *testing.T) {
	env := newTestGate(t, appForTest(nil, "generic"))
	cookieVal := signSession(env.cfg.CookieSecret, time.Now().Add(5*time.Minute).Unix())
	rec := serve(env.handler, http.MethodPost, "http://app.example.com/api/login", `{}`, map[string]string{
		"Content-Type": "application/json",
		"Cookie":       cookieName + "=" + cookieVal,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("login with gate cookie status=%d body=%s", rec.Code, rec.Body.String())
	}
	if env.upstream.Count() != 1 {
		t.Fatalf("login with cookie not proxied")
	}

	// Jellyfin QuickConnect: Initiate/Connect/Status pass, Authorize needs cookie/device.
	jf := newTestGate(t, appForTest(nil, "jellyfin"))
	for _, path := range []string{"/QuickConnect/Initiate", "/QuickConnect/Connect", "/QuickConnect/Status"} {
		rec := serve(jf.handler, http.MethodPost, "http://app.example.com"+path, `{}`, map[string]string{"Content-Type": "application/json"})
		if rec.Code != http.StatusOK {
			t.Errorf("QuickConnect %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
	}
	rec = serve(jf.handler, http.MethodPost, "http://app.example.com/QuickConnect/Authorize", `{}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Authorize without cookie status=%d", rec.Code)
	}
	cookieVal = signSession(jf.cfg.CookieSecret, time.Now().Add(5*time.Minute).Unix())
	rec = serve(jf.handler, http.MethodPost, "http://app.example.com/QuickConnect/Authorize", `{}`, map[string]string{
		"Content-Type": "application/json",
		"Cookie":       cookieName + "=" + cookieVal,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("Authorize with cookie status=%d body=%s", rec.Code, rec.Body.String())
	}
	tok := signDeviceToken(t, testDeviceSecret, devicePayload{
		ID: "jf", Host: "app.example.com", Exp: time.Now().Add(time.Hour).Unix(), Mode: "header",
	})
	rec = serve(jf.handler, http.MethodPost, "http://app.example.com/QuickConnect/Authorize", `{}`, map[string]string{
		"Content-Type":    "application/json",
		"X-Verity-Device": tok,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("Authorize with device status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestNetworkWindowAfterWallVerification(t *testing.T) {
	env := newTestGate(t, appForTest(func(c *config) {
		c.NetworkWindow = 120 * time.Millisecond
	}, "generic"))
	rec := verifyReq(env.handler, "vfy_token", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Window allows protected login without cookie from same IP.
	rec = serve(env.handler, http.MethodPost, "http://app.example.com/api/login", `{}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("login within network window status=%d body=%s", rec.Code, rec.Body.String())
	}
	if env.upstream.Count() != 1 {
		t.Fatalf("window login not proxied")
	}
	// It never bypasses the HTML wall.
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{"Accept": "text/html"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Verity.render") {
		t.Fatalf("network window bypassed HTML wall: status=%d", rec.Code)
	}
	time.Sleep(180 * time.Millisecond)
	rec = serve(env.handler, http.MethodPost, "http://app.example.com/api/login", `{}`, map[string]string{"Content-Type": "application/json"})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expired network window status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMultiAppRoutingAndUnknownHost421(t *testing.T) {
	upA := &upstreamRecorder{}
	srvA := httptest.NewServer(http.HandlerFunc(upA.serveHTTP))
	t.Cleanup(srvA.Close)
	upB := &upstreamRecorder{}
	srvB := httptest.NewServer(http.HandlerFunc(upB.serveHTTP))
	t.Cleanup(srvB.Close)
	env := newGateWithUpstreamServer(t, srvA, func(c *config) {
		c.Apps = []appConfig{
			{Host: "media.example.com", Upstream: srvA.URL, Profile: "jellyfin"},
			{Host: "git.example.com", Upstream: srvB.URL, Profile: "gitea"},
		}
	})
	rec := serve(env.handler, http.MethodGet, "http://media.example.com/api/items", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream GET /api/items") {
		t.Fatalf("media route status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = serve(env.handler, http.MethodGet, "http://git.example.com/api/v1/version", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream GET /api/v1/version") {
		t.Fatalf("gitea route status=%d body=%s", rec.Code, rec.Body.String())
	}
	if upA.Count() != 1 || upB.Count() != 1 {
		t.Fatalf("upstream counts = %d/%d", upA.Count(), upB.Count())
	}
	rec = serve(env.handler, http.MethodGet, "http://unknown.example.com/anything", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host status=%d, want 421", rec.Code)
	}
	if upA.Count() != 1 || upB.Count() != 1 {
		t.Fatal("unknown host reached an upstream")
	}

	// Combined with ALLOWED_HOSTS: both must accept the host.
	env2 := newGateWithUpstreamServer(t, srvA, func(c *config) {
		c.AllowedHosts = []string{"media.example.com"}
		c.Apps = []appConfig{
			{Host: "media.example.com", Upstream: srvA.URL, Profile: "jellyfin"},
			{Host: "git.example.com", Upstream: srvB.URL, Profile: "gitea"},
		}
	})
	rec = serve(env2.handler, http.MethodGet, "http://git.example.com/api/version", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("ALLOWED_HOSTS mismatch status=%d", rec.Code)
	}
	rec = serve(env2.handler, http.MethodGet, "http://media.example.com/api/version", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed app host status=%d", rec.Code)
	}
}

func TestConfigDeviceAppsEnvAndAppsFileParsing(t *testing.T) {
	dir := t.TempDir()
	yamlPath := dir + "/apps.yaml"
	yamlContent := "apps:\n  - host: media.example.com\n    upstream: http://127.0.0.1:8096\n    profile: jellyfin\n    protected_paths: [/custom/]\n  - host: git.example.com\n    upstream: http://127.0.0.1:3001\n"
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	jsonPath := dir + "/apps.json"
	jsonContent := `{"apps":[{"host":"app.example.com","upstream":"http://127.0.0.1:9000","profile":"generic"}]}`
	if err := os.WriteFile(jsonPath, []byte(jsonContent), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"VERITY_GATE_VERITY_URL":               "https://captcha.example.com/",
		"VERITY_GATE_SITE_KEY":                 "pub_key",
		"VERITY_GATE_SECRET_KEY":               "vsk_secret",
		"VERITY_GATE_COOKIE_SECRET":            "0123456789abcdef0123456789abcdef",
		"VERITY_GATE_APPS_FILE":                yamlPath,
		"VERITY_GATE_DEVICE_SECRET":            "shared-secret",
		"VERITY_GATE_DEVICE_CHECK_TTL_SECONDS": "45",
		"VERITY_GATE_NETWORK_WINDOW_SECONDS":   "10",
	}
	cfg, err := loadConfig(nil, envGetter(env), io.Discard)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Upstream != nil || len(cfg.Apps) != 2 || cfg.Apps[0].Profile != "jellyfin" ||
		len(cfg.Apps[0].ProtectedPaths) != 1 || cfg.Apps[1].Profile != "generic" {
		t.Fatalf("apps config = %+v", cfg.Apps)
	}
	if cfg.DeviceSecret != "shared-secret" || cfg.DeviceCheckURL != "https://captcha.example.com/api/v1/gate/device-check" ||
		cfg.DeviceCheckTTL != 45*time.Second || cfg.NetworkWindow != 10*time.Second {
		t.Fatalf("device config = %q %q %v %v", cfg.DeviceSecret, cfg.DeviceCheckURL, cfg.DeviceCheckTTL, cfg.NetworkWindow)
	}
	env["VERITY_GATE_APPS_FILE"] = jsonPath
	env["VERITY_GATE_DEVICE_CHECK_URL"] = "off"
	cfg, err = loadConfig(nil, envGetter(env), io.Discard)
	if err != nil {
		t.Fatalf("loadConfig json: %v", err)
	}
	if len(cfg.Apps) != 1 || cfg.Apps[0].Host != "app.example.com" || cfg.DeviceCheckURL != "" {
		t.Fatalf("json apps/device check = %+v %q", cfg.Apps, cfg.DeviceCheckURL)
	}
	env["VERITY_GATE_NETWORK_WINDOW_SECONDS"] = "-1"
	if _, err := loadConfig(nil, envGetter(env), io.Discard); err == nil {
		t.Fatal("expected negative network window error")
	}
}
