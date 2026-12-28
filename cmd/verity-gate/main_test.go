package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type siteVerifyCall struct {
	Request     siteVerifyRequest
	ContentType string
}

type mockVerity struct {
	server  *httptest.Server
	mu      sync.Mutex
	calls   []siteVerifyCall
	respond func(siteVerifyRequest) (int, string)
}

func newMockVerity(t *testing.T) *mockVerity {
	t.Helper()
	m := &mockVerity{}
	m.server = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockVerity) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/v1/siteverify" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var req siteVerifyRequest
	_ = json.Unmarshal(raw, &req)
	m.mu.Lock()
	m.calls = append(m.calls, siteVerifyCall{Request: req, ContentType: r.Header.Get("Content-Type")})
	respond := m.respond
	m.mu.Unlock()
	status, body := http.StatusOK, `{"success":true,"assurance":2}`
	if respond != nil {
		status, body = respond(req)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (m *mockVerity) setRespond(fn func(siteVerifyRequest) (int, string)) {
	m.mu.Lock()
	m.respond = fn
	m.mu.Unlock()
}

func (m *mockVerity) Calls() []siteVerifyCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]siteVerifyCall, len(m.calls))
	copy(out, m.calls)
	return out
}

type upstreamReq struct {
	Method string
	URI    string
	Host   string
	Header http.Header
	Body   string
}

type upstreamRecorder struct {
	mu   sync.Mutex
	reqs []upstreamReq
}

func (u *upstreamRecorder) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	u.mu.Lock()
	u.reqs = append(u.reqs, upstreamReq{
		Method: r.Method,
		URI:    r.URL.RequestURI(),
		Host:   r.Host,
		Header: r.Header.Clone(),
		Body:   string(body),
	})
	u.mu.Unlock()
	ct := "text/plain; charset=utf-8"
	switch {
	case strings.HasSuffix(r.URL.Path, ".css"):
		ct = "text/css; charset=utf-8"
	case strings.HasSuffix(r.URL.Path, ".png"):
		ct = "image/png"
	case r.URL.Path == "/" || r.URL.Path == "/page" || r.URL.Path == "/dashboard" || strings.HasSuffix(r.URL.Path, ".html"):
		ct = "text/html; charset=utf-8"
	case strings.HasPrefix(r.URL.Path, "/api/"):
		ct = "application/json"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "upstream %s %s body=%s", r.Method, r.URL.RequestURI(), string(body))
}

func (u *upstreamRecorder) Requests() []upstreamReq {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]upstreamReq, len(u.reqs))
	copy(out, u.reqs)
	return out
}

func (u *upstreamRecorder) Count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.reqs)
}

type testEnv struct {
	cfg      config
	handler  http.Handler
	verity   *mockVerity
	upstream *upstreamRecorder
}

func newTestGate(t *testing.T, modify func(*config)) *testEnv {
	t.Helper()
	mv := newMockVerity(t)
	up := &upstreamRecorder{}
	upSrv := httptest.NewServer(http.HandlerFunc(up.serveHTTP))
	t.Cleanup(upSrv.Close)
	target, err := url.Parse(upSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{
		Upstream:     target,
		Listen:       ":0",
		VerityURL:    mv.server.URL,
		SiteKey:      "pub_test",
		SecretKey:    "vsk_test",
		CookieSecret: []byte("0123456789abcdef0123456789abcdef"),
		TTL:          300 * time.Second,
		Action:       "page",
		WidgetURL:    mv.server.URL + "/widget.js",
		APIBase:      mv.server.URL,
	}
	if modify != nil {
		modify(&cfg)
	}
	g, err := newGate(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("newGate: %v", err)
	}
	return &testEnv{cfg: cfg, handler: g, verity: mv, upstream: up}
}

func serve(h http.Handler, method, target, body string, headers map[string]string) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rd)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func verifyReq(h http.Handler, token string, headers map[string]string) *httptest.ResponseRecorder {
	hdr := map[string]string{
		"Content-Type": "application/json",
		"Origin":       "http://app.example.com",
	}
	for k, v := range headers {
		if v == "" {
			delete(hdr, k)
		} else {
			hdr[k] = v
		}
	}
	return serve(h, http.MethodPost, "http://app.example.com/__gate/verify", `{"token":`+strconv.Quote(token)+`}`, hdr)
}

func sessionCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieName {
			return c
		}
	}
	return nil
}

func TestHelp(t *testing.T) {
	var stdout, stderr strings.Builder
	code := run([]string{"--help"}, func(string) string { return "" }, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	out := stderr.String()
	for _, want := range []string{
		"Usage:", "VERITY_GATE_UPSTREAM", "VERITY_GATE_LISTEN", "VERITY_GATE_VERITY_URL",
		"VERITY_GATE_SITE_KEY", "VERITY_GATE_SECRET_KEY", "VERITY_GATE_COOKIE_SECRET",
		"VERITY_GATE_TTL_SECONDS", "VERITY_GATE_ACTION", "VERITY_GATE_WIDGET_URL",
		"VERITY_GATE_VERITY_API_BASE", "VERITY_GATE_ALLOW_LIMITED", "VERITY_GATE_TRUSTED_PROXY",
		"-upstream", "-listen", "-verity-url", "-site-key", "-secret-key",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("help output missing %q", want)
		}
	}
}

func envGetter(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestConfigDefaultsAndFlags(t *testing.T) {
	env := map[string]string{
		"VERITY_GATE_UPSTREAM":      "http://127.0.0.1:3000",
		"VERITY_GATE_VERITY_URL":    "https://verity.example.com/",
		"VERITY_GATE_SITE_KEY":      "pub_key",
		"VERITY_GATE_SECRET_KEY":    "vsk_secret",
		"VERITY_GATE_COOKIE_SECRET": "0123456789abcdef0123456789abcdef",
	}
	cfg, err := loadConfig(nil, envGetter(env), io.Discard)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Listen != defaultListen || cfg.TTL != 300*time.Second || cfg.Action != "page" {
		t.Errorf("defaults wrong: listen=%q ttl=%v action=%q", cfg.Listen, cfg.TTL, cfg.Action)
	}
	if cfg.WidgetURL != "https://verity.example.com/widget.js" || cfg.APIBase != "https://verity.example.com" {
		t.Errorf("widget defaults wrong: %q %q", cfg.WidgetURL, cfg.APIBase)
	}
	if cfg.AllowLimited || cfg.TrustedProxy {
		t.Errorf("bool defaults should be false: allowLimited=%v trustedProxy=%v", cfg.AllowLimited, cfg.TrustedProxy)
	}
	if string(cfg.CookieSecret) != env["VERITY_GATE_COOKIE_SECRET"] {
		t.Errorf("cookie secret not taken from env")
	}
	if cfg.Upstream.String() != "http://127.0.0.1:3000" {
		t.Errorf("upstream = %q", cfg.Upstream)
	}

	// Flags override env values, including widget/API alias overrides.
	cfg, err = loadConfig([]string{
		"-upstream", "http://127.0.0.1:4000",
		"-listen", "127.0.0.1:9090",
		"-verity-url", "https://captcha.internal.example",
		"-site-key", "pub_flag",
		"-secret-key", "vsk_flag",
		"-ttl-seconds", "60",
		"-action", "checkout",
		"-widget-url", "https://alias.example/w.js",
		"-api-base", "https://alias.example",
		"-allow-limited",
		"-trusted-proxy",
	}, envGetter(env), io.Discard)
	if err != nil {
		t.Fatalf("loadConfig flags: %v", err)
	}
	if cfg.Listen != "127.0.0.1:9090" || cfg.TTL != 60*time.Second || cfg.Action != "checkout" ||
		cfg.SiteKey != "pub_flag" || cfg.SecretKey != "vsk_flag" || !cfg.AllowLimited || !cfg.TrustedProxy ||
		cfg.WidgetURL != "https://alias.example/w.js" || cfg.APIBase != "https://alias.example" ||
		cfg.VerityURL != "https://captcha.internal.example" {
		t.Errorf("flag overrides not applied: %+v", cfg)
	}
}

func TestConfigEnvTrustedProxyAliasAndRandomSecret(t *testing.T) {
	env := map[string]string{
		"VERITY_GATE_UPSTREAM":   "http://127.0.0.1:3000",
		"VERITY_GATE_VERITY_URL": "http://127.0.0.1:8080",
		"VERITY_GATE_SITE_KEY":   "pub_key",
		"VERITY_GATE_SECRET_KEY": "vsk_secret",
		"TRUSTED_PROXY":          "true",
	}
	cfg1, err := loadConfig(nil, envGetter(env), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg1.TrustedProxy {
		t.Error("TRUSTED_PROXY fallback not honored")
	}
	cfg2, err := loadConfig(nil, envGetter(env), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg1.CookieSecret) != minCookieSecretLen || len(cfg2.CookieSecret) != minCookieSecretLen {
		t.Fatalf("random cookie secret length = %d/%d", len(cfg1.CookieSecret), len(cfg2.CookieSecret))
	}
	if string(cfg1.CookieSecret) == string(cfg2.CookieSecret) {
		t.Error("random cookie secret should differ per startup")
	}
}

func TestConfigValidationErrors(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"VERITY_GATE_UPSTREAM":      "http://127.0.0.1:3000",
			"VERITY_GATE_VERITY_URL":    "https://verity.example.com",
			"VERITY_GATE_SITE_KEY":      "pub_key",
			"VERITY_GATE_SECRET_KEY":    "vsk_secret",
			"VERITY_GATE_COOKIE_SECRET": "0123456789abcdef0123456789abcdef",
		}
	}
	cases := []struct {
		name string
		args []string
		env  func(map[string]string)
	}{
		{"missing upstream", nil, func(m map[string]string) { delete(m, "VERITY_GATE_UPSTREAM") }},
		{"missing verity url", nil, func(m map[string]string) { delete(m, "VERITY_GATE_VERITY_URL") }},
		{"missing site key", nil, func(m map[string]string) { delete(m, "VERITY_GATE_SITE_KEY") }},
		{"missing secret key", nil, func(m map[string]string) { delete(m, "VERITY_GATE_SECRET_KEY") }},
		{"bad upstream scheme", nil, func(m map[string]string) { m["VERITY_GATE_UPSTREAM"] = "ftp://x" }},
		{"upstream credentials", nil, func(m map[string]string) { m["VERITY_GATE_UPSTREAM"] = "http://u:p@127.0.0.1:3000" }},
		{"short cookie secret", nil, func(m map[string]string) { m["VERITY_GATE_COOKIE_SECRET"] = "short" }},
		{"bad ttl env", nil, func(m map[string]string) { m["VERITY_GATE_TTL_SECONDS"] = "abc" }},
		{"zero ttl flag", []string{"-ttl-seconds", "0"}, nil},
		{"long action", nil, func(m map[string]string) { m["VERITY_GATE_ACTION"] = strings.Repeat("a", 65) }},
		{"bad widget url", nil, func(m map[string]string) { m["VERITY_GATE_WIDGET_URL"] = "javascript:alert(1)" }},
		{"bad api base", nil, func(m map[string]string) { m["VERITY_GATE_VERITY_API_BASE"] = "/relative" }},
		{"extra arg", []string{"extra"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := base()
			if tc.env != nil {
				tc.env(m)
			}
			if _, err := loadConfig(tc.args, envGetter(m), io.Discard); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestUnauthenticatedHTMLShowsWall(t *testing.T) {
	env := newTestGate(t, nil)
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
		"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if env.upstream.Count() != 0 {
		t.Fatalf("upstream was hit %d times, want 0", env.upstream.Count())
	}
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self' 'wasm-unsafe-eval'", env.verity.server.URL, "connect-src", env.verity.server.URL, "nonce-", "style-src 'self' 'unsafe-inline'", "worker-src blob:"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q missing %q", csp, want)
		}
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Error("missing basic security headers")
	}
	body := rec.Body.String()
	for _, want := range []string{
		`<script src="` + env.verity.server.URL + `/widget.js"`,
		`data-sitekey="pub_test"`,
		`data-action="page"`,
		`data-api-base="` + env.verity.server.URL + `"`,
		`data-verify-url="/__gate/verify"`,
		`Verity.render`,
		`/__gate/verify`,
		`fetch(`,
		`location.reload()`,
		`<noscript>`,
		`aria-live="polite"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("wall body missing %q", want)
		}
	}
	if strings.Contains(body, "vsk_test") || strings.Contains(body, "0123456789abcdef") {
		t.Error("wall leaks server secret")
	}
}

func TestWallHEADHasNoBody(t *testing.T) {
	env := newTestGate(t, nil)
	rec := serve(env.handler, http.MethodHead, "http://app.example.com/page", "", map[string]string{"Accept": "text/html"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("HEAD body length = %d, want 0", rec.Body.Len())
	}
	if rec.Header().Get("Content-Length") == "" {
		t.Error("HEAD wall missing Content-Length")
	}
}

func TestExtensionlessFallbackAndNonHTMLDetection(t *testing.T) {
	cases := []struct {
		name     string
		method   string
		target   string
		accept   string
		wantWall bool
	}{
		{"extensionless wildcard", "GET", "http://app.example.com/dashboard", "*/*", true},
		{"extensionless no accept", "GET", "http://app.example.com/dashboard", "", true},
		{"extensionless text/html", "GET", "http://app.example.com/dashboard", "text/html", true},
		{"extensionless json accept", "GET", "http://app.example.com/api/items", "application/json", false},
		{"css asset", "GET", "http://app.example.com/app.css", "text/css,*/*;q=0.1", false},
		{"css asset wildcard", "GET", "http://app.example.com/app.css", "*/*", false},
		{"image asset", "GET", "http://app.example.com/logo.png", "image/avif,image/webp,*/*;q=0.8", false},
		{"api get", "GET", "http://app.example.com/api/data", "application/json", false},
		{"post with html accept", "POST", "http://app.example.com/form", "text/html", false},
		{"websocket upgrade", "GET", "http://app.example.com/socket", "*/*", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestGate(t, nil)
			hdr := map[string]string{}
			if tc.accept != "" {
				hdr["Accept"] = tc.accept
			}
			if tc.name == "websocket upgrade" {
				hdr["Connection"] = "Upgrade"
				hdr["Upgrade"] = "websocket"
			}
			rec := serve(env.handler, tc.method, tc.target, "", hdr)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			isWall := strings.Contains(rec.Body.String(), "Verity.render")
			if isWall != tc.wantWall {
				t.Errorf("wall = %v, want %v", isWall, tc.wantWall)
			}
			if tc.wantWall && env.upstream.Count() != 0 {
				t.Error("upstream hit for wall request")
			}
			if !tc.wantWall && env.upstream.Count() != 1 {
				t.Errorf("upstream hits = %d, want 1", env.upstream.Count())
			}
		})
	}
}

func TestNonHTMLPassesThrough(t *testing.T) {
	env := newTestGate(t, nil)
	cases := []struct {
		method string
		target string
		body   string
		accept string
	}{
		{"GET", "http://app.example.com/app.css?v=2", "", "text/css,*/*;q=0.1"},
		{"GET", "http://app.example.com/logo.png", "", "image/png"},
		{"GET", "http://app.example.com/api/items?limit=5", "", "application/json"},
		{"POST", "http://app.example.com/api/submit", `{"hello":"world"}`, "text/html"},
		{"PUT", "http://app.example.com/api/item/1", "data", "application/json"},
		{"DELETE", "http://app.example.com/api/item/1", "", "*/*"},
	}
	for i, tc := range cases {
		rec := serve(env.handler, tc.method, tc.target, tc.body, map[string]string{
			"Accept": tc.accept,
			"Cookie": "vg_session_v3=forged; theme=dark",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: status = %d", tc.method, tc.target, rec.Code)
		}
		if strings.Contains(rec.Body.String(), "Verity.render") {
			t.Fatalf("%s %s returned wall", tc.method, tc.target)
		}
		reqs := env.upstream.Requests()
		if len(reqs) != i+1 {
			t.Fatalf("%s %s: upstream count = %d", tc.method, tc.target, len(reqs))
		}
		got := reqs[i]
		u, _ := url.Parse(tc.target)
		if got.Method != tc.method || got.URI != u.RequestURI() || got.Body != tc.body {
			t.Errorf("upstream got %s %s body=%q, want %s %s body=%q", got.Method, got.URI, got.Body, tc.method, u.RequestURI(), tc.body)
		}
		if got.Host != "app.example.com" {
			t.Errorf("Host = %q, want app.example.com", got.Host)
		}
		if got.Header.Get("X-Forwarded-Host") != "app.example.com" || got.Header.Get("X-Forwarded-Proto") != "http" {
			t.Errorf("forwarded host/proto = %q/%q", got.Header.Get("X-Forwarded-Host"), got.Header.Get("X-Forwarded-Proto"))
		}
		if got.Header.Get("X-Forwarded-For") != "192.0.2.1" {
			t.Errorf("X-Forwarded-For = %q, want 192.0.2.1", got.Header.Get("X-Forwarded-For"))
		}
		if strings.Contains(got.Header.Get("Cookie"), cookieName) {
			t.Errorf("gate cookie forwarded upstream: %q", got.Header.Get("Cookie"))
		}
		if !strings.Contains(got.Header.Get("Cookie"), "theme=dark") {
			t.Errorf("app cookie lost: %q", got.Header.Get("Cookie"))
		}
	}
}

func TestResponseBasedHTMLGating(t *testing.T) {
	t.Run("non-html accept to upstream html shows wall", func(t *testing.T) {
		env := newTestGate(t, nil)
		for _, target := range []string{"http://app.example.com/dashboard", "http://app.example.com/page.html"} {
			rec := serve(env.handler, http.MethodGet, target, "", map[string]string{
				"Accept": "application/json",
				"Cookie": "vg_session_v3=forged",
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("%s status = %d, want 200", target, rec.Code)
			}
			body := rec.Body.String()
			if !strings.Contains(body, "Verity.render") {
				t.Errorf("%s did not return wall: %q", target, body)
			}
			if strings.Contains(body, "upstream GET") {
				t.Errorf("%s leaked upstream HTML: %q", target, body)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("%s Cache-Control = %q, want no-store", target, got)
			}
			if rec.Header().Get("Content-Security-Policy") == "" {
				t.Errorf("%s wall missing CSP", target)
			}
		}
		if env.upstream.Count() != 2 {
			t.Fatalf("upstream hits = %d, want 2", env.upstream.Count())
		}
	})

	t.Run("upgrade header does not bypass html response gate", func(t *testing.T) {
		env := newTestGate(t, nil)
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/dashboard", "", map[string]string{
			"Accept":     "application/json",
			"Upgrade":    "websocket",
			"Connection": "Upgrade",
			"Cookie":     "vg_session_v3=forged",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "Verity.render") || strings.Contains(body, "upstream GET") {
			t.Fatalf("Upgrade request bypassed response HTML gate: %q", body)
		}
	})

	t.Run("valid cookie allows upstream html with non-html accept", func(t *testing.T) {
		env := newTestGate(t, nil)
		cookie := signSession(env.cfg.CookieSecret, time.Now().Add(time.Minute).Unix())
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/dashboard", "", map[string]string{
			"Accept": "application/json",
			"Cookie": cookieName + "=" + cookie,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "upstream GET /dashboard") || strings.Contains(body, "Verity.render") {
			t.Errorf("unexpected body: %q", body)
		}
		if got := rec.Header().Get("Cache-Control"); got != "private, no-store" {
			t.Errorf("Cache-Control = %q, want private, no-store", got)
		}
		if !strings.Contains(strings.ToLower(rec.Header().Get("Vary")), "cookie") {
			t.Errorf("Vary = %q, want Cookie", rec.Header().Get("Vary"))
		}
	})

	t.Run("api json passes without cookie", func(t *testing.T) {
		env := newTestGate(t, nil)
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/api/items", "", map[string]string{
			"Accept": "application/json",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "upstream GET /api/items") || strings.Contains(body, "Verity.render") {
			t.Errorf("unexpected body: %q", body)
		}
	})

	t.Run("static css passes without cookie", func(t *testing.T) {
		env := newTestGate(t, nil)
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/app.css", "", map[string]string{
			"Accept": "text/css,*/*;q=0.1",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "upstream GET /app.css") || strings.Contains(body, "Verity.render") {
			t.Errorf("unexpected body: %q", body)
		}
	})

	t.Run("head to upstream html shows wall headers without body", func(t *testing.T) {
		env := newTestGate(t, nil)
		rec := serve(env.handler, http.MethodHead, "http://app.example.com/dashboard", "", map[string]string{
			"Accept": "application/json",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		if rec.Body.Len() != 0 {
			t.Errorf("HEAD body length = %d, want 0", rec.Body.Len())
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), "text/html") || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("unexpected wall headers: %v", rec.Header())
		}
	})
}

func TestVerifySuccessSetsCookieAndGrantsAccess(t *testing.T) {
	env := newTestGate(t, nil)
	rec := verifyReq(env.handler, "vfy_good_token", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify status = %d, body=%s", rec.Code, rec.Body.String())
	}
	if strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
		t.Errorf("verify body = %q", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("verify response missing no-store")
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("verify response must not set CORS headers")
	}
	setCookie := rec.Header().Get("Set-Cookie")
	for _, want := range []string{"vg_session_v3=", "Path=/", "Max-Age=300", "HttpOnly", "SameSite=Lax"} {
		if !strings.Contains(setCookie, want) {
			t.Errorf("Set-Cookie %q missing %q", setCookie, want)
		}
	}
	if strings.Contains(setCookie, "Secure") {
		t.Errorf("plain HTTP verify should not mark cookie Secure: %q", setCookie)
	}
	c := sessionCookie(rec)
	if c == nil {
		t.Fatal("no session cookie set")
	}
	if !validSessionValue(env.cfg.CookieSecret, c.Value, time.Now()) {
		t.Error("issued cookie failed validation")
	}
	calls := env.verity.Calls()
	if len(calls) != 1 {
		t.Fatalf("siteverify calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if call.ContentType != "application/json" {
		t.Errorf("siteverify content-type = %q", call.ContentType)
	}
	if call.Request.Secret != "vsk_test" || call.Request.Response != "vfy_good_token" ||
		call.Request.Action != "page" || call.Request.RemoteIP != "192.0.2.1" {
		t.Errorf("siteverify request wrong: %+v", call.Request)
	}

	// Verified request to an HTML page is proxied, with the gate cookie stripped.
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/page?tab=1", "", map[string]string{
		"Accept": "text/html",
		"Cookie": cookieName + "=" + c.Value + "; app_session=abc123",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("proxied status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "upstream GET /page?tab=1") || strings.Contains(body, "Verity.render") {
		t.Errorf("unexpected proxied body: %q", body)
	}
	if rec.Header().Get("Cache-Control") != "private, no-store" {
		t.Errorf("proxied HTML Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}
	if !strings.Contains(strings.ToLower(rec.Header().Get("Vary")), "cookie") {
		t.Errorf("proxied HTML Vary = %q, want Cookie", rec.Header().Get("Vary"))
	}
	reqs := env.upstream.Requests()
	if len(reqs) != 1 {
		t.Fatalf("upstream count = %d, want 1", len(reqs))
	}
	if strings.Contains(reqs[0].Header.Get("Cookie"), cookieName) {
		t.Errorf("gate cookie leaked upstream: %q", reqs[0].Header.Get("Cookie"))
	}
	if !strings.Contains(reqs[0].Header.Get("Cookie"), "app_session=abc123") {
		t.Errorf("app cookie not forwarded: %q", reqs[0].Header.Get("Cookie"))
	}

	// Tampered cookie fails and shows the wall without hitting upstream.
	tampered := c.Value[:len(c.Value)-1] + "0"
	if tampered == c.Value {
		tampered = c.Value[:len(c.Value)-1] + "1"
	}
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
		"Accept": "text/html",
		"Cookie": cookieName + "=" + tampered,
	})
	if !strings.Contains(rec.Body.String(), "Verity.render") {
		t.Error("tampered cookie was accepted")
	}
	if env.upstream.Count() != 1 {
		t.Errorf("upstream hit with tampered cookie")
	}
}

func TestVerifyCookieSecureBehindHTTPSProxy(t *testing.T) {
	env := newTestGate(t, nil)
	rec := verifyReq(env.handler, "vfy_good", map[string]string{
		"Origin":            "https://app.example.com",
		"X-Forwarded-Proto": "https",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	setCookie := rec.Header().Get("Set-Cookie")
	if !strings.Contains(setCookie, "Secure") {
		t.Errorf("Set-Cookie %q missing Secure for X-Forwarded-Proto https", setCookie)
	}
	if c := sessionCookie(rec); c == nil || !c.Secure {
		t.Errorf("parsed cookie not Secure: %+v", c)
	}
}

func TestVerifyRejections(t *testing.T) {
	cases := []struct {
		name       string
		respond    func(siteVerifyRequest) (int, string)
		token      string
		modify     func(*config)
		wantStatus int
		wantCall   bool
	}{
		{
			name: "success false",
			respond: func(siteVerifyRequest) (int, string) {
				return 200, `{"success":false,"assurance":2,"error-codes":["invalid-input-response"]}`
			},
			token:      "bad",
			wantStatus: http.StatusForbidden,
			wantCall:   true,
		},
		{
			name:       "assurance zero passive rejected",
			respond:    func(siteVerifyRequest) (int, string) { return 200, `{"success":true,"assurance":0}` },
			token:      "passive",
			wantStatus: http.StatusForbidden,
			wantCall:   true,
		},
		{
			name:       "assurance omitted defaults zero rejected",
			respond:    func(siteVerifyRequest) (int, string) { return 200, `{"success":true}` },
			token:      "omitted",
			wantStatus: http.StatusForbidden,
			wantCall:   true,
		},
		{
			name:       "limited access rejected by default",
			respond:    func(siteVerifyRequest) (int, string) { return 200, `{"success":true,"assurance":2,"access":"limited"}` },
			token:      "limited",
			wantStatus: http.StatusForbidden,
			wantCall:   true,
		},
		{
			name:       "limited access allowed with flag",
			respond:    func(siteVerifyRequest) (int, string) { return 200, `{"success":true,"assurance":2,"access":"limited"}` },
			token:      "limited",
			modify:     func(c *config) { c.AllowLimited = true },
			wantStatus: http.StatusOK,
			wantCall:   true,
		},
		{
			name:       "full access accepted",
			respond:    func(siteVerifyRequest) (int, string) { return 200, `{"success":true,"assurance":1,"access":"full"}` },
			token:      "full",
			wantStatus: http.StatusOK,
			wantCall:   true,
		},
		{
			name:       "unknown access rejected",
			respond:    func(siteVerifyRequest) (int, string) { return 200, `{"success":true,"assurance":2,"access":"partial"}` },
			token:      "weird",
			wantStatus: http.StatusForbidden,
			wantCall:   true,
		},
		{
			name:       "siteverify non-200 rejected",
			respond:    func(siteVerifyRequest) (int, string) { return 503, `{"success":true,"assurance":2}` },
			token:      "down",
			wantStatus: http.StatusForbidden,
			wantCall:   true,
		},
		{
			name:       "siteverify invalid json rejected",
			respond:    func(siteVerifyRequest) (int, string) { return 200, `not json` },
			token:      "garbled",
			wantStatus: http.StatusForbidden,
			wantCall:   true,
		},
		{
			name:       "empty token rejected locally",
			token:      "",
			wantStatus: http.StatusForbidden,
			wantCall:   false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := newTestGate(t, tc.modify)
			if tc.respond != nil {
				env.verity.setRespond(tc.respond)
			}
			rec := verifyReq(env.handler, tc.token, nil)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			body := strings.TrimSpace(rec.Body.String())
			if tc.wantStatus != http.StatusOK && body != `{"ok":false}` {
				t.Errorf("failure body = %q, want generic {\"ok\":false}", body)
			}
			if tc.wantStatus != http.StatusOK && strings.Contains(strings.ToLower(rec.Header().Get("Set-Cookie")), "vg_session_v3=") {
				t.Errorf("failure set cookie: %q", rec.Header().Get("Set-Cookie"))
			}
			if strings.Contains(body, tc.token) && tc.token != "" {
				t.Errorf("response leaks token: %q", body)
			}
			calls := env.verity.Calls()
			if tc.wantCall && len(calls) != 1 {
				t.Errorf("siteverify calls = %d, want 1", len(calls))
			}
			if !tc.wantCall && len(calls) != 0 {
				t.Errorf("siteverify calls = %d, want 0", len(calls))
			}
		})
	}
}

func TestSiteVerifyUnreachableRejected(t *testing.T) {
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	env := newTestGate(t, func(c *config) { c.VerityURL = closedURL })
	rec := verifyReq(env.handler, "vfy_token", nil)
	if rec.Code != http.StatusForbidden || strings.TrimSpace(rec.Body.String()) != `{"ok":false}` {
		t.Fatalf("status=%d body=%q, want 403 generic", rec.Code, rec.Body.String())
	}
}

func TestCookieExpiryAndTampering(t *testing.T) {
	env := newTestGate(t, nil)
	secret := env.cfg.CookieSecret
	now := time.Now()

	badCookies := map[string]string{
		"expired":           signSession(secret, now.Add(-time.Minute).Unix()),
		"just expired":      signSession(secret, now.Add(-time.Second).Unix()),
		"wrong secret":      signSession([]byte("ffffffffffffffffffffffffffffffff"), now.Add(time.Hour).Unix()),
		"garbage":           "not-a-cookie",
		"missing signature": strconv.FormatInt(now.Add(time.Hour).Unix(), 10) + ".",
		"swapped expiry": func() string {
			v := signSession(secret, now.Add(time.Hour).Unix())
			exp, sig, _ := strings.Cut(v, ".")
			n, _ := strconv.ParseInt(exp, 10, 64)
			return strconv.FormatInt(n+1, 10) + "." + sig
		}(),
	}
	for name, value := range badCookies {
		t.Run(name, func(t *testing.T) {
			rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
				"Accept": "text/html",
				"Cookie": cookieName + "=" + value,
			})
			if !strings.Contains(rec.Body.String(), "Verity.render") {
				t.Errorf("bad cookie %q was accepted", name)
			}
		})
	}
	if env.upstream.Count() != 0 {
		t.Fatalf("upstream hits = %d, want 0", env.upstream.Count())
	}

	good := signSession(secret, now.Add(time.Minute).Unix())
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
		"Accept": "text/html",
		"Cookie": cookieName + "=" + good,
	})
	if !strings.Contains(rec.Body.String(), "upstream GET /page") {
		t.Errorf("valid signed cookie was rejected: %q", rec.Body.String())
	}
	if env.upstream.Count() != 1 {
		t.Errorf("upstream hits = %d, want 1", env.upstream.Count())
	}
}

func TestVerifyInputGuardsAndSameOrigin(t *testing.T) {
	t.Run("method not allowed", func(t *testing.T) {
		env := newTestGate(t, nil)
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodOptions} {
			rec := serve(env.handler, method, "http://app.example.com/__gate/verify", "", nil)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("%s status = %d, want 405", method, rec.Code)
			}
			if rec.Header().Get("Allow") != http.MethodPost {
				t.Errorf("%s Allow = %q", method, rec.Header().Get("Allow"))
			}
			if rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("%s set CORS header", method)
			}
		}
		if len(env.verity.Calls()) != 0 {
			t.Error("siteverify called for non-POST")
		}
	})

	t.Run("content type must be json", func(t *testing.T) {
		env := newTestGate(t, nil)
		for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
			rec := serve(env.handler, http.MethodPost, "http://app.example.com/__gate/verify", `{"token":"vfy_x"}`, map[string]string{
				"Content-Type": ct,
				"Origin":       "http://app.example.com",
			})
			if rec.Code != http.StatusUnsupportedMediaType {
				t.Errorf("Content-Type %q status = %d, want 415", ct, rec.Code)
			}
		}
		if len(env.verity.Calls()) != 0 {
			t.Error("siteverify called with non-JSON content type")
		}
	})

	t.Run("json content type with charset accepted", func(t *testing.T) {
		env := newTestGate(t, nil)
		rec := verifyReq(env.handler, "vfy_x", map[string]string{"Content-Type": "application/json; charset=utf-8"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
		}
	})

	t.Run("body too large", func(t *testing.T) {
		env := newTestGate(t, nil)
		body := `{"token":"` + strings.Repeat("a", maxVerifyBody+100) + `"}`
		rec := serve(env.handler, http.MethodPost, "http://app.example.com/__gate/verify", body, map[string]string{
			"Content-Type": "application/json",
			"Origin":       "http://app.example.com",
		})
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
		if len(env.verity.Calls()) != 0 {
			t.Error("siteverify called for oversized body")
		}
	})

	t.Run("malformed json", func(t *testing.T) {
		env := newTestGate(t, nil)
		rec := serve(env.handler, http.MethodPost, "http://app.example.com/__gate/verify", `{"token":`, map[string]string{
			"Content-Type": "application/json",
			"Origin":       "http://app.example.com",
		})
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rec.Code)
		}
	})

	t.Run("cross-origin rejected", func(t *testing.T) {
		env := newTestGate(t, nil)
		cases := []map[string]string{
			{"Content-Type": "application/json", "Origin": "https://evil.example"},
			{"Content-Type": "application/json", "Origin": "http://evil.example"},
			{"Content-Type": "application/json", "Origin": "null"},
			{"Content-Type": "application/json", "Origin": "http://app.example.com.evil.example"},
			{"Content-Type": "application/json", "Origin": "https://app.example.com"}, // scheme mismatch on plain HTTP
			{"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
		}
		for _, hdr := range cases {
			rec := serve(env.handler, http.MethodPost, "http://app.example.com/__gate/verify", `{"token":"vfy_x"}`, hdr)
			if rec.Code != http.StatusForbidden {
				t.Errorf("headers %v: status = %d, want 403", hdr, rec.Code)
			}
			if rec.Header().Get("Access-Control-Allow-Origin") != "" {
				t.Errorf("headers %v: CORS header set", hdr)
			}
		}
		if len(env.verity.Calls()) != 0 {
			t.Error("siteverify called for cross-origin request")
		}
	})

	t.Run("same-origin https behind proxy accepted", func(t *testing.T) {
		env := newTestGate(t, nil)
		rec := verifyReq(env.handler, "vfy_x", map[string]string{
			"Origin":            "https://app.example.com",
			"X-Forwarded-Proto": "https",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
		}
	})
}

func TestRemoteIPTrustedProxy(t *testing.T) {
	t.Run("untrusted proxy ignores X-Forwarded-For", func(t *testing.T) {
		env := newTestGate(t, nil)
		rec := verifyReq(env.handler, "vfy_x", map[string]string{"X-Forwarded-For": "203.0.113.7, 10.0.0.1"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		calls := env.verity.Calls()
		if len(calls) != 1 || calls[0].Request.RemoteIP != "192.0.2.1" {
			t.Fatalf("remoteip = %+v, want socket IP 192.0.2.1", calls)
		}
	})

	t.Run("trusted proxy uses right-most X-Forwarded-For", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.TrustedProxy = true })
		rec := verifyReq(env.handler, "vfy_x", map[string]string{"X-Forwarded-For": "1.2.3.4, 203.0.113.9"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		calls := env.verity.Calls()
		if len(calls) != 1 || calls[0].Request.RemoteIP != "203.0.113.9" {
			t.Fatalf("remoteip = %+v, want 203.0.113.9", calls)
		}
	})

	t.Run("trusted proxy skips trailing empty X-Forwarded-For entries", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.TrustedProxy = true })
		rec := verifyReq(env.handler, "vfy_x", map[string]string{"X-Forwarded-For": "1.2.3.4, 203.0.113.9, "})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		calls := env.verity.Calls()
		if len(calls) != 1 || calls[0].Request.RemoteIP != "203.0.113.9" {
			t.Fatalf("remoteip = %+v, want 203.0.113.9", calls)
		}
	})

	t.Run("trusted proxy ignores invalid right-most X-Forwarded-For", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.TrustedProxy = true })
		rec := verifyReq(env.handler, "vfy_x", map[string]string{"X-Forwarded-For": "203.0.113.7, not-an-ip"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		calls := env.verity.Calls()
		if len(calls) != 1 || calls[0].Request.RemoteIP != "192.0.2.1" {
			t.Fatalf("remoteip = %+v, want fallback 192.0.2.1", calls)
		}
	})

	t.Run("untrusted proxy strips spoofed forwarding headers", func(t *testing.T) {
		env := newTestGate(t, nil)
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/api/x", "", map[string]string{
			"Accept":            "application/json",
			"X-Forwarded-For":   "1.2.3.4, 203.0.113.7",
			"X-Forwarded-Host":  "evil.example",
			"X-Forwarded-Proto": "https",
			"X-Real-IP":         "1.2.3.4",
			"Forwarded":         "for=1.2.3.4",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		got := env.upstream.Requests()[0]
		if got.Header.Get("X-Forwarded-For") != "192.0.2.1" {
			t.Errorf("untrusted gateway forwarded X-Forwarded-For = %q", got.Header.Get("X-Forwarded-For"))
		}
		if got.Header.Get("X-Real-IP") != "192.0.2.1" {
			t.Errorf("X-Real-IP = %q, want 192.0.2.1", got.Header.Get("X-Real-IP"))
		}
		if got.Header.Get("Forwarded") != "" {
			t.Errorf("Forwarded leaked upstream: %q", got.Header.Get("Forwarded"))
		}
		if got.Header.Get("X-Forwarded-Host") != "app.example.com" {
			t.Errorf("X-Forwarded-Host = %q, want app.example.com", got.Header.Get("X-Forwarded-Host"))
		}
		if got.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("X-Forwarded-Proto = %q", got.Header.Get("X-Forwarded-Proto"))
		}
	})

	t.Run("trusted proxy rewrites forwarding headers with resolved client IP", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.TrustedProxy = true })
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/api/x", "", map[string]string{
			"Accept":            "application/json",
			"X-Forwarded-For":   "1.2.3.4, 203.0.113.9",
			"X-Forwarded-Host":  "evil.example",
			"X-Forwarded-Proto": "https",
			"X-Real-IP":         "1.2.3.4",
			"Forwarded":         "for=1.2.3.4",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		got := env.upstream.Requests()[0]
		if got.Header.Get("X-Forwarded-For") != "203.0.113.9" {
			t.Errorf("X-Forwarded-For = %q, want 203.0.113.9", got.Header.Get("X-Forwarded-For"))
		}
		if got.Header.Get("X-Real-IP") != "203.0.113.9" {
			t.Errorf("X-Real-IP = %q, want 203.0.113.9", got.Header.Get("X-Real-IP"))
		}
		if got.Header.Get("Forwarded") != "" {
			t.Errorf("Forwarded leaked upstream: %q", got.Header.Get("Forwarded"))
		}
		if got.Header.Get("X-Forwarded-Host") != "app.example.com" {
			t.Errorf("X-Forwarded-Host = %q, want app.example.com", got.Header.Get("X-Forwarded-Host"))
		}
		if got.Header.Get("X-Forwarded-Proto") != "https" {
			t.Errorf("X-Forwarded-Proto = %q", got.Header.Get("X-Forwarded-Proto"))
		}
	})
}

func TestHealthLogoutAndUnknownGatePaths(t *testing.T) {
	env := newTestGate(t, nil)
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/__gate/health", "", nil)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "ok" {
		t.Fatalf("health = %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("health missing no-store")
	}
	if rec := serve(env.handler, http.MethodPost, "http://app.example.com/__gate/health", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("health POST status = %d, want 405", rec.Code)
	}

	rec = serve(env.handler, http.MethodGet, "http://app.example.com/__gate/logout", "", map[string]string{"X-Forwarded-Proto": "https"})
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
		t.Fatalf("logout = %d %q", rec.Code, rec.Body.String())
	}
	setCookie := rec.Header().Get("Set-Cookie")
	for _, want := range []string{"vg_session_v3=", "Max-Age=0", "Path=/", "HttpOnly", "SameSite=Lax", "Secure"} {
		if !strings.Contains(setCookie, want) {
			t.Errorf("logout Set-Cookie %q missing %q", setCookie, want)
		}
	}
	if rec := serve(env.handler, http.MethodPost, "http://app.example.com/__gate/logout", "", nil); rec.Code != http.StatusOK {
		t.Errorf("logout POST status = %d", rec.Code)
	}
	if rec := serve(env.handler, http.MethodPut, "http://app.example.com/__gate/logout", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("logout PUT status = %d, want 405", rec.Code)
	}

	rec = serve(env.handler, http.MethodGet, "http://app.example.com/__gate/other", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unknown gate path status = %d, want 404", rec.Code)
	}
	if env.upstream.Count() != 0 {
		t.Error("gate namespace requests leaked upstream")
	}
}

func TestCustomWidgetAliasAndAction(t *testing.T) {
	env := newTestGate(t, func(c *config) {
		c.WidgetURL = "https://alias.example.com/assets/widget.js"
		c.APIBase = "https://alias.example.com"
		c.Action = "download"
		c.AllowLimited = true
	})
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{"Accept": "text/html"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`<script src="https://alias.example.com/assets/widget.js"`,
		`data-api-base="https://alias.example.com"`,
		`data-action="download"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("wall missing %q", want)
		}
	}
	if strings.Contains(body, env.verity.server.URL+"/widget.js") {
		t.Error("wall still uses default widget URL")
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' 'wasm-unsafe-eval' https://alias.example.com") ||
		!strings.Contains(csp, "connect-src 'self' https://alias.example.com") {
		t.Errorf("CSP does not use alias origin: %q", csp)
	}
	if strings.Contains(csp, env.verity.server.URL) {
		t.Errorf("CSP should not include default Verity origin when aliased: %q", csp)
	}

	env.verity.setRespond(func(siteVerifyRequest) (int, string) {
		return 200, `{"success":true,"assurance":2,"access":"limited"}`
	})
	rec = verifyReq(env.handler, "vfy_ltd", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("limited verify status = %d body=%s", rec.Code, rec.Body.String())
	}
	calls := env.verity.Calls()
	if len(calls) != 1 || calls[0].Request.Action != "download" {
		t.Fatalf("siteverify action = %+v, want download", calls)
	}
}

func TestProxyUpstreamFailureReturns502(t *testing.T) {
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	upURL, _ := url.Parse(closed.URL)
	closed.Close()
	cfg := config{
		Upstream:     upURL,
		Listen:       ":0",
		VerityURL:    "http://127.0.0.1:1",
		SiteKey:      "pub_test",
		SecretKey:    "vsk_test",
		CookieSecret: []byte("0123456789abcdef0123456789abcdef"),
		TTL:          time.Minute,
		Action:       "page",
		WidgetURL:    "http://127.0.0.1:1/widget.js",
		APIBase:      "http://127.0.0.1:1",
	}
	g, err := newGate(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	rec := serve(g, http.MethodGet, "http://app.example.com/api/x", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}
