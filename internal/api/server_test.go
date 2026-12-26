package api_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/vaproh/verity/internal/api"
	"github.com/vaproh/verity/internal/assets"
	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/engine"
	"github.com/vaproh/verity/internal/providers"
	"github.com/vaproh/verity/internal/providers/arithmetic"
	"github.com/vaproh/verity/internal/providers/audio"
	imageprov "github.com/vaproh/verity/internal/providers/image"
	"github.com/vaproh/verity/internal/providers/pow"
	"github.com/vaproh/verity/internal/providers/text"
	"github.com/vaproh/verity/internal/storage/sqlite"
)

const testAdminPassword = "super-secret-admin-password"

func solidPNG(t testing.TB, w, h int, c color.RGBA) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			// Vary pixels so each generated image compresses differently and
			// has a distinct hash.
			img.SetRGBA(x, y, color.RGBA{uint8(int(c.R) + x*3), uint8(int(c.G) + y*5), uint8(int(c.B) + (x+y)*7), 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func noisePNG(t testing.TB, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	// Deterministic xorshift so the PNG is incompressible and reproducible.
	state := uint64(0x9e3779b97f4a7c15)
	for i := 0; i < len(img.Pix); i++ {
		state ^= state << 13
		state ^= state >> 7
		state ^= state << 17
		img.Pix[i] = byte(state)
	}
	for i := 3; i < len(img.Pix); i += 4 {
		img.Pix[i] = 255
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// fastTestHash produces a valid pbkdf2-sha256 hash with a low iteration count
// so admin logins in tests are fast and do not straddle rate-limit windows.
func fastTestHash(t testing.TB, password string) string {
	t.Helper()
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		t.Fatal(err)
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, 1000, 32)
	if err != nil {
		t.Fatal(err)
	}
	return "pbkdf2-sha256$1000$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key)
}

type apiTest struct {
	t       testing.TB
	srv     *httptest.Server
	store   *sqlite.Store
	cfg     *config.Config
	engine  *engine.Engine
	assets  *assets.Service
	client  *http.Client
	pub     *http.Client // cookieless client for anonymous public requests
	app     *api.Server
	baseURL string
}

func testPackFS(t testing.TB) fstest.MapFS {
	t.Helper()
	files := fstest.MapFS{}
	type item struct {
		cat, slug, label string
		c                color.RGBA
	}
	items := []item{
		{"animals", "cat", "Cat", color.RGBA{200, 80, 40, 255}},
		{"animals", "dog", "Dog", color.RGBA{160, 110, 60, 255}},
		{"animals", "fox", "Fox", color.RGBA{230, 120, 30, 255}},
		{"food", "apple", "Apple", color.RGBA{200, 30, 40, 255}},
		{"food", "banana", "Banana", color.RGBA{230, 200, 40, 255}},
		{"food", "pizza", "Pizza", color.RGBA{210, 150, 50, 255}},
		{"nature", "tree", "Tree", color.RGBA{30, 140, 60, 255}},
		{"nature", "sun", "Sun", color.RGBA{250, 200, 20, 255}},
		{"nature", "leaf", "Leaf", color.RGBA{80, 170, 70, 255}},
		{"vehicles", "car", "Car", color.RGBA{40, 90, 200, 255}},
		{"vehicles", "bus", "Bus", color.RGBA{220, 180, 30, 255}},
		{"vehicles", "train", "Train", color.RGBA{90, 90, 100, 255}},
		{"objects", "book", "Book", color.RGBA{120, 60, 160, 255}},
		{"objects", "clock", "Clock", color.RGBA{60, 160, 170, 255}},
		{"objects", "key", "Key", color.RGBA{190, 160, 50, 255}},
		{"architecture", "house", "House", color.RGBA{170, 100, 80, 255}},
		{"architecture", "tower", "Tower", color.RGBA{100, 110, 130, 255}},
		{"architecture", "bridge", "Bridge", color.RGBA{140, 120, 90, 255}},
		{"household", "chair", "Chair", color.RGBA{130, 90, 50, 255}},
		{"household", "lamp", "Lamp", color.RGBA{230, 190, 80, 255}},
		{"household", "bed", "Bed", color.RGBA{90, 130, 180, 255}},
	}
	// Build a manifest-compatible structure by hand (the assets package manifest
	// type is unexported, so serialize the documented JSON shape directly).
	type mAsset struct {
		ID       string `json:"id"`
		File     string `json:"file"`
		Label    string `json:"label"`
		Category string `json:"category"`
		Width    int    `json:"width"`
		Height   int    `json:"height"`
	}
	type mPack struct {
		Pack     string   `json:"pack"`
		Category string   `json:"category"`
		Title    string   `json:"title"`
		Assets   []mAsset `json:"assets"`
	}
	packs := map[string]*mPack{}
	for i, it := range items {
		p := packs[it.cat]
		if p == nil {
			p = &mPack{Pack: it.cat, Category: it.cat, Title: strings.Title(it.cat)}
			packs[it.cat] = p
		}
		data := solidPNG(t, 24, 24, it.c)
		file := it.cat + "/" + it.slug + ".png"
		files[file] = &fstest.MapFile{Data: data}
		p.Assets = append(p.Assets, mAsset{
			ID: fmt.Sprintf("ast_b%03d_%s_%s", i, it.cat, it.slug), File: file, Label: it.label, Category: it.cat, Width: 24, Height: 24,
		})
	}
	var order []string
	for _, cat := range []string{"animals", "vehicles", "food", "nature", "objects", "architecture", "household"} {
		order = append(order, cat)
	}
	var list []mPack
	for _, cat := range order {
		list = append(list, *packs[cat])
	}
	manifest, _ := json.Marshal(map[string]any{
		"version": 1, "generated_by": "api-test", "license": "MIT", "pack_license": "test",
		"packs": list,
	})
	files["manifest.json"] = &fstest.MapFile{Data: manifest}
	return files
}

func newAPITest(t testing.TB, tweak func(*config.Config)) *apiTest {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Env = "development"
	cfg.BaseURL = "http://example.test"
	cfg.DataDir = dir
	cfg.Database.Path = filepath.Join(dir, "verity.db")
	cfg.Assets.Dir = filepath.Join(dir, "assets")
	cfg.Admin.Username = "admin"
	cfg.Admin.Password = testAdminPassword
	if tweak != nil {
		tweak(&cfg)
	}
	// PBKDF2 at 600k iterations is deliberately slow (~0.3-1.5s per verify).
	// Tests do not need that cost, so hash the configured test password with
	// 1000 iterations (the verifier reads the iteration count from the hash).
	if cfg.Admin.Password != "" && cfg.Admin.PasswordHash == "" {
		cfg.Admin.PasswordHash = fastTestHash(t, cfg.Admin.Password)
		cfg.Admin.Password = ""
	}
	ctx := context.Background()
	store, err := sqlite.Open(cfg.Database.Path, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })

	registry := providers.NewRegistry()
	registry.MustRegister(pow.New(), arithmetic.New(), imageprov.New(), text.New(), audio.New())

	packFS := testPackFS(t)
	var logOut io.Writer = io.Discard
	if os.Getenv("VERITY_TEST_LOGS") != "" {
		logOut = os.Stderr
	}
	quiet := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{Level: slog.LevelDebug}))
	assetSvc, err := assets.New(cfg.Assets, store, packFS, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assetSvc.SeedBuiltins(ctx); err != nil {
		t.Fatalf("seed builtins: %v", err)
	}
	eng, err := engine.New(ctx, &cfg, store, registry, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	s, err := api.New(ctx, api.Options{Cfg: &cfg, Store: store, Engine: eng, Assets: assetSvc, Logger: quiet, Version: "test-version"})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 20 * time.Second}
	pub := &http.Client{Timeout: 20 * time.Second}
	cfg.BaseURL = srv.URL
	return &apiTest{t: t, srv: srv, store: store, cfg: &cfg, engine: eng, assets: assetSvc, client: client, pub: pub, app: s, baseURL: srv.URL}
}

func (a *apiTest) do(method, path, contentType string, body []byte, headers map[string]string) (*http.Response, []byte) {
	a.t.Helper()
	return a.doWith(a.client, method, path, contentType, body, headers)
}

// pubJSON sends an anonymous public API request without cookies, so each call
// behaves like a fresh browser that has not stored a session yet.
func (a *apiTest) pubJSON(method, path string, payload any, headers map[string]string) (*http.Response, []byte) {
	a.t.Helper()
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			a.t.Fatal(err)
		}
	}
	return a.doWith(a.pub, method, path, "application/json", body, headers)
}

func (a *apiTest) doWith(client *http.Client, method, path, contentType string, body []byte, headers map[string]string) (*http.Response, []byte) {
	a.t.Helper()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, a.baseURL+path, rdr)
	if err != nil {
		a.t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func (a *apiTest) json(method, path string, payload any, headers map[string]string) (*http.Response, []byte) {
	a.t.Helper()
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			a.t.Fatal(err)
		}
	}
	return a.do(method, path, "application/json", body, headers)
}

func decode(t testing.TB, data []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("response is not valid JSON: %v\n%s", err, data)
	}
	return m
}

func expectStatus(t testing.TB, resp *http.Response, data []byte, want int) {
	t.Helper()
	if resp.StatusCode != want {
		t.Fatalf("expected HTTP %d, got %d: %s", want, resp.StatusCode, data)
	}
}

func errorCode(t testing.TB, data []byte) string {
	t.Helper()
	m := decode(t, data)
	e, ok := m["error"].(map[string]any)
	if !ok {
		t.Fatalf("missing error envelope: %s", data)
	}
	code, _ := e["code"].(string)
	return code
}

func (a *apiTest) login() string {
	a.t.Helper()
	resp, data := a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": testAdminPassword}, nil)
	expectStatus(a.t, resp, data, 200)
	m := decode(a.t, data)
	csrf, _ := m["csrf_token"].(string)
	if csrf == "" {
		a.t.Fatalf("login returned no csrf token: %s", data)
	}
	return csrf
}

// flush waits for the engine's background audit writer.
func (a *apiTest) flush() {
	a.t.Helper()
	if err := a.engine.FlushAudits(context.Background()); err != nil {
		a.t.Fatalf("flush audits: %v", err)
	}
}

type createdSite struct {
	ID        string
	PublicKey string
	SecretKey string
	Config    domain.SiteConfig
}

func (a *apiTest) createSite(csrf, name string, patch map[string]any) createdSite {
	a.t.Helper()
	headers := map[string]string{"X-CSRF-Token": csrf}
	resp, data := a.json("POST", "/api/v1/admin/sites", map[string]string{"name": name}, headers)
	expectStatus(a.t, resp, data, 201)
	m := decode(a.t, data)
	site := m["site"].(map[string]any)
	keys := m["keys"].(map[string]any)
	cs := createdSite{ID: site["id"].(string), PublicKey: keys["public_key"].(string), SecretKey: keys["secret_key"].(string)}
	if patch != nil {
		resp, data = a.json("PATCH", "/api/v1/admin/sites/"+cs.ID, map[string]any{"config": patch}, headers)
		expectStatus(a.t, resp, data, 200)
	}
	// Read back config.
	resp, data = a.json("GET", "/api/v1/admin/sites/"+cs.ID, nil, nil)
	expectStatus(a.t, resp, data, 200)
	_ = json.Unmarshal(data, &struct {
		Config *domain.SiteConfig `json:"config"`
	}{Config: &cs.Config})
	return cs
}

func chromeHeaders(origin string) map[string]string {
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	h := map[string]string{
		"User-Agent":         ua,
		"Accept":             "application/json",
		"Accept-Language":    "en-US,en;q=0.9",
		"Accept-Encoding":    "gzip, deflate, br, zstd",
		"Sec-Fetch-Site":     "cross-site",
		"Sec-Fetch-Mode":     "cors",
		"Sec-Fetch-Dest":     "empty",
		"Sec-CH-UA":          `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`,
		"Sec-CH-UA-Mobile":   "?0",
		"Sec-CH-UA-Platform": `"Windows"`,
	}
	if origin != "" {
		h["Origin"] = origin
	}
	return h
}

func botHeaders(origin string) map[string]string {
	h := map[string]string{
		"User-Agent":      "python-requests/2.32.3",
		"Accept":          "*/*",
		"Accept-Encoding": "identity",
	}
	if origin != "" {
		h["Origin"] = origin
	}
	return h
}

func chromePayload(sitekey string) map[string]any {
	return map[string]any{
		"sitekey": sitekey, "action": "signup", "hostname": "app.example.com",
		"browser": map[string]any{"js": true, "webcrypto": true, "worker": true, "init_ms": 12},
	}
}

func botPayload(sitekey string) map[string]any {
	return map[string]any{"sitekey": sitekey, "action": "signup", "hostname": "app.example.com"}
}

func TestHealthAndEmbeddedAssets(t *testing.T) {
	a := newAPITest(t, nil)

	resp, data := a.do("GET", "/health", "", nil, nil)
	expectStatus(t, resp, data, 200)
	m := decode(t, data)
	if len(m) != 1 || m["status"] != "ok" {
		t.Fatalf("unexpected health response: %s", data)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("health must be no-store, got %q", resp.Header.Get("Cache-Control"))
	}
	resp, data = a.do("GET", "/api/v1/health", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if string(data) != `{"status":"ok"}` {
		t.Fatalf("health must not disclose version/time/database: %s", data)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatal("security headers missing")
	}

	// Widget JS is served on both paths with ETag and gzip support.
	for _, p := range []string{"/widget.js", "/api/v1/widget.js"} {
		req, _ := http.NewRequest("GET", a.baseURL+p, nil)
		req.Header.Set("Accept-Encoding", "identity")
		r, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != 200 || !strings.Contains(r.Header.Get("Content-Type"), "javascript") || len(body) == 0 {
			t.Fatalf("%s: unexpected response %d %q (%d bytes)", p, r.StatusCode, r.Header.Get("Content-Type"), len(body))
		}
		if r.Header.Get("Access-Control-Allow-Origin") != "*" || r.Header.Get("ETag") == "" {
			t.Fatalf("%s: missing CORS/ETag headers: %v", p, r.Header)
		}
		// Conditional request returns 304.
		req2, _ := http.NewRequest("GET", a.baseURL+p, nil)
		req2.Header.Set("If-None-Match", r.Header.Get("ETag"))
		r2, _ := http.DefaultTransport.RoundTrip(req2)
		r2.Body.Close()
		if r2.StatusCode != http.StatusNotModified {
			t.Fatalf("%s: expected 304, got %d", p, r2.StatusCode)
		}
		// Gzip encoding is offered and decodes to the identity body.
		req3, _ := http.NewRequest("GET", a.baseURL+p, nil)
		req3.Header.Set("Accept-Encoding", "gzip")
		r3, err := http.DefaultTransport.RoundTrip(req3)
		if err != nil {
			t.Fatal(err)
		}
		gz, _ := io.ReadAll(r3.Body)
		r3.Body.Close()
		if r3.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(bytes.NewReader(gz))
			if err != nil {
				t.Fatal(err)
			}
			unz, _ := io.ReadAll(zr)
			if !bytes.Equal(unz, body) {
				t.Fatalf("%s: gzip body differs from identity body", p)
			}
		} else if !bytes.Equal(gz, body) {
			t.Fatalf("%s: unexpected encoding %q", p, r3.Header.Get("Content-Encoding"))
		}
	}
	for _, p := range []string{"/widget.css", "/api/v1/widget.css"} {
		resp, data := a.do("GET", p, "", nil, nil)
		expectStatus(t, resp, data, 200)
		if !strings.Contains(resp.Header.Get("Content-Type"), "text/css") {
			t.Fatalf("%s: wrong content type %q", p, resp.Header.Get("Content-Type"))
		}
	}

	// Dashboard: /admin redirects, /admin/ has CSP, SPA fallback works.
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := noRedirect.Get(a.baseURL + "/admin")
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/admin/" {
		t.Fatalf("expected redirect to /admin/, got %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	for _, p := range []string{"/admin/", "/admin/sites", "/admin/analytics"} {
		resp, data := a.do("GET", p, "", nil, nil)
		expectStatus(t, resp, data, 200)
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("%s: missing CSP header: %q", p, csp)
		}
		if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
			t.Fatalf("%s: expected HTML, got %q", p, resp.Header.Get("Content-Type"))
		}
	}
	resp, data = a.do("GET", "/admin/app.js", "", nil, nil)
	expectStatus(t, resp, data, 200)
	resp, data = a.do("GET", "/admin/does-not-exist.js", "", nil, nil)
	expectStatus(t, resp, data, 404)
	if errorCode(t, data) != "not_found" {
		t.Fatalf("unexpected 404 body: %s", data)
	}
	// Unknown API endpoints return JSON, not HTML.
	resp, data = a.do("GET", "/api/v1/nope", "", nil, nil)
	expectStatus(t, resp, data, 404)
	_ = errorCode(t, data)
	resp, data = a.do("PUT", "/api/v1/challenges", "", nil, nil)
	expectStatus(t, resp, data, 404)
	_ = errorCode(t, data)
}

func TestAdminAuthCSRFAndRateLimit(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) { c.Limits.AdminLoginPerMinute = 3 })

	resp, data := a.json("GET", "/api/v1/admin/me", nil, nil)
	expectStatus(t, resp, data, 401)
	if errorCode(t, data) != "unauthorized" {
		t.Fatalf("unexpected body: %s", data)
	}
	// Wrong password and wrong username.
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": "wrong-password"}, nil)
	expectStatus(t, resp, data, 401)
	if errorCode(t, data) != "invalid_credentials" {
		t.Fatalf("unexpected body: %s", data)
	}
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "root", "password": testAdminPassword}, nil)
	expectStatus(t, resp, data, 401)

	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": testAdminPassword}, nil)
	expectStatus(t, resp, data, 200)
	csrf, _ := decode(t, data)["csrf_token"].(string)
	if csrf == "" {
		t.Fatalf("login returned no csrf token: %s", data)
	}
	// Session cookie flags (inspected on the raw Set-Cookie header).
	setCookie := resp.Header.Get("Set-Cookie")
	for _, want := range []string{"verity_admin=", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=43200"} {
		if !strings.Contains(setCookie, want) {
			t.Fatalf("admin cookie missing %q: %q", want, setCookie)
		}
	}
	resp, data = a.json("GET", "/api/v1/admin/me", nil, nil)
	expectStatus(t, resp, data, 200)
	me := decode(t, data)
	if me["username"] != "admin" || me["csrf_token"] != csrf || me["version"] != "test-version" {
		t.Fatalf("unexpected /me: %s", data)
	}
	// Mutations require the CSRF header.
	resp, data = a.json("POST", "/api/v1/admin/sites", map[string]string{"name": "No CSRF"}, nil)
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "csrf_failed" {
		t.Fatalf("expected csrf_failed, got %s", data)
	}
	resp, data = a.json("POST", "/api/v1/admin/sites", map[string]string{"name": "Bad CSRF"}, map[string]string{"X-CSRF-Token": "nope"})
	expectStatus(t, resp, data, 403)
	// Cross-origin admin mutations are refused even with a valid CSRF token.
	resp, data = a.json("POST", "/api/v1/admin/sites", map[string]string{"name": "Evil"}, map[string]string{
		"X-CSRF-Token": csrf, "Origin": "https://evil.example",
	})
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "origin_not_allowed" {
		t.Fatalf("expected origin_not_allowed, got %s", data)
	}
	// Same-origin Origin header is accepted.
	resp, data = a.json("POST", "/api/v1/admin/sites", map[string]string{"name": "Same Origin"}, map[string]string{
		"X-CSRF-Token": csrf, "Origin": a.baseURL,
	})
	expectStatus(t, resp, data, 201)

	// Logout invalidates the session.
	resp, data = a.json("POST", "/api/v1/admin/logout", nil, map[string]string{"X-CSRF-Token": csrf})
	expectStatus(t, resp, data, 200)
	resp, data = a.json("GET", "/api/v1/admin/me", nil, nil)
	expectStatus(t, resp, data, 401)

	// Login rate limiting (3 allowed per minute; 3 attempts already happened in
	// this test: 2 failures + 1 success).
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": "whatever"}, nil)
	expectStatus(t, resp, data, 429)
	if resp.Header.Get("Retry-After") == "" || errorCode(t, data) != "rate_limited" {
		t.Fatalf("expected rate_limited with Retry-After: %s", data)
	}
}

func TestSiteLifecycleAdminAPI(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	auth := map[string]string{"X-CSRF-Token": csrf}

	// Create.
	resp, data := a.json("POST", "/api/v1/admin/sites", map[string]string{"name": "My App"}, auth)
	expectStatus(t, resp, data, 201)
	m := decode(t, data)
	siteID := m["site"].(map[string]any)["id"].(string)
	keys := m["keys"].(map[string]any)
	pub := keys["public_key"].(string)
	secret := keys["secret_key"].(string)
	if !strings.HasPrefix(siteID, "site_") || !strings.HasPrefix(pub, "pub_") || !strings.HasPrefix(secret, "vsk_") {
		t.Fatalf("unexpected key formats: %s %s", pub, secret)
	}
	if _, ok := m["config"].(map[string]any)["widget"]; !ok {
		t.Fatalf("create response should include default config: %s", data)
	}
	// Duplicate name.
	resp, data = a.json("POST", "/api/v1/admin/sites", map[string]string{"name": "My App"}, auth)
	expectStatus(t, resp, data, 409)
	// Invalid names.
	for _, name := range []string{"", "   ", strings.Repeat("x", 65), "bad\nname"} {
		resp, data = a.json("POST", "/api/v1/admin/sites", map[string]string{"name": name}, auth)
		expectStatus(t, resp, data, 422)
	}

	// List.
	resp, data = a.json("GET", "/api/v1/admin/sites", nil, nil)
	expectStatus(t, resp, data, 200)
	if strings.Contains(string(data), secret) || strings.Contains(string(data), "secret_hash") {
		t.Fatalf("site list leaks secrets: %s", data)
	}
	list := decode(t, data)["sites"].([]any)
	if len(list) != 1 {
		t.Fatalf("expected 1 site, got %d", len(list))
	}
	row := list[0].(map[string]any)
	if row["public_key"] != pub || row["active_key_id"] == "" || row["stats"] == nil {
		t.Fatalf("unexpected site list row: %v", row)
	}

	// Detail never exposes secrets.
	resp, data = a.json("GET", "/api/v1/admin/sites/"+siteID, nil, nil)
	expectStatus(t, resp, data, 200)
	if strings.Contains(string(data), secret) || strings.Contains(string(data), "secret_hash") {
		t.Fatalf("site detail leaks secrets: %s", data)
	}
	detail := decode(t, data)
	if len(detail["keys"].([]any)) != 1 {
		t.Fatalf("expected 1 key: %s", data)
	}

	// Patch name + config merge.
	resp, data = a.json("PATCH", "/api/v1/admin/sites/"+siteID, map[string]any{
		"name":   "My App Renamed",
		"config": map[string]any{"widget": map[string]any{"theme": "dark"}, "origins": []string{"https://app.example.com"}},
	}, auth)
	expectStatus(t, resp, data, 200)
	patched := decode(t, data)
	if patched["site"].(map[string]any)["name"] != "My App Renamed" {
		t.Fatalf("name not updated: %s", data)
	}
	cfgMap := patched["config"].(map[string]any)
	if cfgMap["widget"].(map[string]any)["theme"] != "dark" || cfgMap["widget"].(map[string]any)["size"] != "normal" {
		t.Fatalf("config merge failed: %s", data)
	}
	if len(cfgMap["origins"].([]any)) != 1 {
		t.Fatalf("origins not saved: %s", data)
	}
	// Invalid config patch.
	resp, data = a.json("PATCH", "/api/v1/admin/sites/"+siteID, map[string]any{"config": map[string]any{"widget": map[string]any{"theme": "neon"}}}, auth)
	expectStatus(t, resp, data, 422)
	if errorCode(t, data) != "validation_failed" {
		t.Fatalf("expected validation_failed: %s", data)
	}
	// Empty patch body.
	resp, data = a.json("PATCH", "/api/v1/admin/sites/"+siteID, map[string]any{}, auth)
	expectStatus(t, resp, data, 400)
	// Unknown site.
	resp, data = a.json("PATCH", "/api/v1/admin/sites/site_missing", map[string]any{"name": "X"}, auth)
	expectStatus(t, resp, data, 404)
	resp, data = a.json("GET", "/api/v1/admin/sites/site_missing", nil, nil)
	expectStatus(t, resp, data, 404)

	// Public config reflects widget config and never leaks secrets.
	resp, data = a.do("GET", "/api/v1/sites/"+pub+"/config", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatal("public config should allow any origin")
	}
	pubCfg := decode(t, data)
	widget := pubCfg["widget"].(map[string]any)
	if pubCfg["sitekey"] != pub || widget["theme"] != "dark" {
		t.Fatalf("public config mismatch: %s", data)
	}
	chs := pubCfg["challenges"].(map[string]any)
	if chs["audio_available"] != true || chs["audio_alternative"] != true || len(chs["interactive"].([]any)) != 3 {
		t.Fatalf("unexpected public challenges config: %s", data)
	}
	if strings.Contains(string(data), secret) || strings.Contains(string(data), "secret") || strings.Contains(string(data), "thresholds") {
		t.Fatalf("public config leaks private data: %s", data)
	}
	resp, data = a.do("GET", "/api/v1/sites/pub_unknown/config", "", nil, nil)
	expectStatus(t, resp, data, 404)
	resp, data = a.do("GET", "/api/v1/sites/not-a-key/config", "", nil, nil)
	expectStatus(t, resp, data, 404)

	// Key history and rotation.
	resp, data = a.json("GET", "/api/v1/admin/sites/"+siteID+"/keys", nil, nil)
	expectStatus(t, resp, data, 200)
	if strings.Contains(string(data), "secret") {
		t.Fatalf("key history leaks secret data: %s", data)
	}
	if len(decode(t, data)["keys"].([]any)) != 1 {
		t.Fatalf("expected one key: %s", data)
	}
	resp, data = a.json("POST", "/api/v1/admin/sites/"+siteID+"/keys/rotate", nil, auth)
	expectStatus(t, resp, data, 201)
	rot := decode(t, data)
	newKeys := rot["keys"].(map[string]any)
	newPub := newKeys["public_key"].(string)
	newSecret := newKeys["secret_key"].(string)
	if rot["revoked"].(float64) != 1 || newPub == pub || newSecret == secret {
		t.Fatalf("unexpected rotation response: %s", data)
	}
	resp, data = a.json("GET", "/api/v1/admin/sites/"+siteID+"/keys", nil, nil)
	expectStatus(t, resp, data, 200)
	keyList := decode(t, data)["keys"].([]any)
	if len(keyList) != 2 {
		t.Fatalf("expected 2 keys after rotation, got %d", len(keyList))
	}
	revoked := 0
	for _, k := range keyList {
		if k.(map[string]any)["revoked_at"] != nil {
			revoked++
		}
	}
	if revoked != 1 {
		t.Fatalf("expected exactly one revoked key: %s", data)
	}
	// Old public key no longer resolves; new one does.
	resp, data = a.do("GET", "/api/v1/sites/"+pub+"/config", "", nil, nil)
	expectStatus(t, resp, data, 404)
	resp, data = a.do("GET", "/api/v1/sites/"+newPub+"/config", "", nil, nil)
	expectStatus(t, resp, data, 200)
	// Old secret no longer authenticates siteverify.
	resp, data = a.json("POST", "/api/v1/siteverify", map[string]string{"secret": secret, "response": "vfy_x"}, nil)
	expectStatus(t, resp, data, 200)
	sv := decode(t, data)
	if sv["success"] != false || sv["error-codes"].([]any)[0] != "invalid-input-secret" {
		t.Fatalf("old secret should be invalid after rotation: %s", data)
	}

	// Delete.
	resp, data = a.json("DELETE", "/api/v1/admin/sites/"+siteID, nil, auth)
	expectStatus(t, resp, data, 204)
	resp, data = a.json("GET", "/api/v1/admin/sites/"+siteID, nil, nil)
	expectStatus(t, resp, data, 404)
	resp, data = a.do("GET", "/api/v1/sites/"+newPub+"/config", "", nil, nil)
	expectStatus(t, resp, data, 404)
	resp, data = a.json("DELETE", "/api/v1/admin/sites/"+siteID, nil, auth)
	expectStatus(t, resp, data, 404)
}

func TestPublicChallengeFlowAndCORS(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "Public Flow", map[string]any{
		"origins": []string{"https://good.example"},
		"challenge": map[string]any{
			"interactive_order": []string{"arithmetic"},
			"strong_order":      []string{"arithmetic"},
			"arithmetic":        map[string]any{"operations": []string{"add"}, "difficulty": "easy"},
		},
	})

	// Disallowed origin is rejected without CORS headers.
	resp, data := a.json("POST", "/api/v1/challenges", botPayload(site.PublicKey), botHeaders("https://evil.example"))
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "origin_not_allowed" || resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("unexpected disallowed-origin response: %s headers=%v", data, resp.Header)
	}

	// Preflight.
	req, _ := http.NewRequest("OPTIONS", a.baseURL+"/api/v1/challenges", nil)
	req.Header.Set("Origin", "https://good.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	pre, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	pre.Body.Close()
	if pre.StatusCode != 204 || pre.Header.Get("Access-Control-Allow-Origin") != "https://good.example" ||
		!strings.Contains(pre.Header.Get("Access-Control-Allow-Headers"), "X-Verity-Session") ||
		pre.Header.Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("bad preflight response: %d %v", pre.StatusCode, pre.Header)
	}

	// Clean browser from the allowed origin gets passive approval.
	resp, data = a.json("POST", "/api/v1/challenges", chromePayload(site.PublicKey), chromeHeaders("https://good.example"))
	expectStatus(t, resp, data, 200)
	if resp.Header.Get("Access-Control-Allow-Origin") != "https://good.example" ||
		resp.Header.Get("Access-Control-Allow-Credentials") != "" || !strings.Contains(resp.Header.Get("Vary"), "Origin") {
		t.Fatalf("missing CORS headers on challenge response: %v", resp.Header)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("challenge responses must not be cached: %q", resp.Header.Get("Cache-Control"))
	}
	pm := decode(t, data)
	if pm["status"] != "verified" || !strings.HasPrefix(pm["token"].(string), "vfy_") || !strings.HasPrefix(pm["session"].(string), "ses_") {
		t.Fatalf("expected passive verification: %s", data)
	}
	passiveToken := pm["token"].(string)
	// Public endpoints must not set cookies: the widget carries its opaque
	// session token in the request body / X-Verity-Session header.
	if sc := resp.Header.Get("Set-Cookie"); sc != "" {
		t.Fatalf("public challenge responses must not set cookies, got %q", sc)
	}
	// Siteverify with JSON.
	resp, data = a.json("POST", "/api/v1/siteverify", map[string]string{"secret": site.SecretKey, "response": passiveToken, "remoteip": "203.0.113.5"}, nil)
	expectStatus(t, resp, data, 200)
	sv := decode(t, data)
	if sv["success"] != true || sv["action"] != "signup" || sv["hostname"] != "app.example.com" ||
		sv["sitekey"] != site.PublicKey || sv["challenge_type"] != "passive" || len(sv["error-codes"].([]any)) != 0 {
		t.Fatalf("unexpected siteverify success: %s", data)
	}
	if sv["challenge_ts"] == "" || sv["challenge_ts"] == nil {
		t.Fatalf("challenge_ts missing: %s", data)
	}
	// Bot request gets an arithmetic challenge.
	resp, data = a.json("POST", "/api/v1/challenges", botPayload(site.PublicKey), botHeaders("https://good.example"))
	expectStatus(t, resp, data, 200)
	cm := decode(t, data)
	if cm["status"] != "challenge" {
		t.Fatalf("expected a challenge, got %s", data)
	}
	session := cm["session"].(string)
	ch := cm["challenge"].(map[string]any)
	if ch["type"] != "arithmetic" || ch["attempts_left"].(float64) != 3 || ch["max_attempts"].(float64) != 3 {
		t.Fatalf("unexpected challenge object: %v", ch)
	}
	payload := ch["payload"].(map[string]any)
	expr := payload["expression"].(string)
	var x, y int
	if _, err := fmt.Sscanf(expr, "%d + %d", &x, &y); err != nil {
		t.Fatalf("unexpected expression %q: %v", expr, err)
	}
	answer := fmt.Sprintf("%d", x+y)
	id := ch["id"].(string)

	// Wrong session is rejected.
	resp, data = a.json("POST", "/api/v1/challenges/"+id+"/verify", map[string]any{"answer": "1", "session": "ses_wrong"}, nil)
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "session_mismatch" {
		t.Fatalf("expected session_mismatch: %s", data)
	}
	// Wrong answer.
	resp, data = a.json("POST", "/api/v1/challenges/"+id+"/verify", map[string]any{"answer": fmt.Sprintf("%d", x+y+1)}, map[string]string{"X-Verity-Session": session})
	expectStatus(t, resp, data, 200)
	fail := decode(t, data)
	if fail["status"] != "failed" || fail["attempts_left"].(float64) != 2 {
		t.Fatalf("unexpected failed response: %s", data)
	}
	// Correct answer via header session.
	resp, data = a.json("POST", "/api/v1/challenges/"+id+"/verify", map[string]any{"answer": answer}, map[string]string{"X-Verity-Session": session})
	expectStatus(t, resp, data, 200)
	ok := decode(t, data)
	if ok["status"] != "verified" || !strings.HasPrefix(ok["token"].(string), "vfy_") {
		t.Fatalf("expected verified: %s", data)
	}
	// Re-verifying the solved challenge is a conflict.
	resp, data = a.json("POST", "/api/v1/challenges/"+id+"/verify", map[string]any{"answer": answer}, map[string]string{"X-Verity-Session": session})
	expectStatus(t, resp, data, 409)
	if errorCode(t, data) != "already_verified" {
		t.Fatalf("expected already_verified: %s", data)
	}
	// Redeem the token once; the second redemption is refused.
	resp, data = a.json("POST", "/api/v1/siteverify", map[string]string{"secret": site.SecretKey, "response": ok["token"].(string)}, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["success"] != true {
		t.Fatalf("token should redeem: %s", data)
	}
	resp, data = a.json("POST", "/api/v1/siteverify", map[string]string{"secret": site.SecretKey, "response": ok["token"].(string)}, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["error-codes"].([]any)[0] != "timeout-or-duplicate" {
		t.Fatalf("expected replay failure: %s", data)
	}
	// Replay via form encoding also fails.
	form := "secret=" + site.SecretKey + "&response=" + passiveToken
	resp, data = a.do("POST", "/api/v1/siteverify", "application/x-www-form-urlencoded", []byte(form), nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["success"] != false || decode(t, data)["error-codes"].([]any)[0] != "timeout-or-duplicate" {
		t.Fatalf("expected timeout-or-duplicate on replay: %s", data)
	}

	// Unknown challenge and malformed ids.
	resp, data = a.json("POST", "/api/v1/challenges/chl_aaaaaaaaaaaaaaaaaaaa/verify", map[string]any{"answer": "1"}, map[string]string{"X-Verity-Session": session})
	expectStatus(t, resp, data, 404)
	if errorCode(t, data) != "challenge_not_found" {
		t.Fatalf("expected challenge_not_found: %s", data)
	}
	resp, data = a.json("POST", "/api/v1/challenges/../../etc/verify", map[string]any{"answer": "1"}, nil)
	if resp.StatusCode != 404 && resp.StatusCode != 301 {
		t.Fatalf("path traversal attempt should not reach a handler: %d %s", resp.StatusCode, data)
	}

	// Validation and size limits.
	resp, data = a.do("POST", "/api/v1/challenges", "application/json", []byte("{not json"), nil)
	expectStatus(t, resp, data, 400)
	if errorCode(t, data) != "invalid_request" {
		t.Fatalf("expected invalid_request: %s", data)
	}
	resp, data = a.json("POST", "/api/v1/challenges", map[string]any{"sitekey": "pub_unknown"}, nil)
	expectStatus(t, resp, data, 400)
	if errorCode(t, data) != "invalid_sitekey" {
		t.Fatalf("expected invalid_sitekey: %s", data)
	}
	big := bytes.Repeat([]byte(" "), int(a.cfg.Limits.MaxBodyBytes)+1024)
	resp, data = a.do("POST", "/api/v1/challenges", "application/json", append([]byte(`{"sitekey":"`), big...), nil)
	expectStatus(t, resp, data, 413)
	if errorCode(t, data) != "payload_too_large" {
		t.Fatalf("expected payload_too_large: %s", data)
	}
	// Trailing garbage after JSON is rejected.
	resp, data = a.do("POST", "/api/v1/challenges", "application/json", []byte(`{"sitekey":"x"} {"extra":1}`), nil)
	expectStatus(t, resp, data, 400)
}

func TestSiteVerifyValidation(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "SV", nil)
	other := a.createSite(csrf, "SV Other", nil)

	check := func(body map[string]string, want string) {
		t.Helper()
		resp, data := a.json("POST", "/api/v1/siteverify", body, nil)
		expectStatus(t, resp, data, 200)
		m := decode(t, data)
		if m["success"] != false || len(m["error-codes"].([]any)) != 1 || m["error-codes"].([]any)[0] != want {
			t.Fatalf("expected %s, got %s", want, data)
		}
	}
	check(map[string]string{"response": "vfy_x"}, "missing-input-secret")
	check(map[string]string{"secret": "vsk_bogus", "response": "vfy_x"}, "invalid-input-secret")
	check(map[string]string{"secret": site.SecretKey}, "missing-input-response")
	check(map[string]string{"secret": site.SecretKey, "response": "vfy_bogus"}, "invalid-input-response")

	// A token issued for one site cannot be redeemed with another site's key,
	// and remains valid for its own site.
	resp, data := a.json("POST", "/api/v1/challenges", chromePayload(site.PublicKey), chromeHeaders(""))
	expectStatus(t, resp, data, 200)
	tok := decode(t, data)["token"].(string)
	check(map[string]string{"secret": other.SecretKey, "response": tok}, "invalid-input-response")
	resp, data = a.json("POST", "/api/v1/siteverify", map[string]string{"secret": site.SecretKey, "response": tok}, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["success"] != true {
		t.Fatalf("token should still be valid for its own site: %s", data)
	}
	// Malformed JSON body → 400 with error envelope.
	resp, data = a.do("POST", "/api/v1/siteverify", "application/json", []byte("{bad"), nil)
	expectStatus(t, resp, data, 400)
	_ = errorCode(t, data)
	// Oversized body → 413.
	big := bytes.Repeat([]byte("a"), 70<<10)
	resp, data = a.do("POST", "/api/v1/siteverify", "application/x-www-form-urlencoded", big, nil)
	expectStatus(t, resp, data, 413)
}

func multipartBody(t testing.TB, fields map[string]string, fileField, filename string, fileData []byte) (string, []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if fileField != "" {
		fw, err := mw.CreateFormFile(fileField, filename)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(fileData)
	}
	_ = mw.Close()
	return mw.FormDataContentType(), buf.Bytes()
}

func makeTestZip(t testing.TB, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestAdminAssetsAPI(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) {
		c.Assets.MaxUploadBytes = 4096
		c.Assets.PerSiteQuota = 10
	})
	csrf := a.login()
	auth := map[string]string{"X-CSRF-Token": csrf}
	site := a.createSite(csrf, "Assets Site", nil)
	other := a.createSite(csrf, "Other Site", nil)

	// Built-in listing (21 seeded test assets).
	resp, data := a.json("GET", "/api/v1/admin/assets?scope=builtin&limit=100", nil, nil)
	expectStatus(t, resp, data, 200)
	lm := decode(t, data)
	if lm["total"].(float64) != 21 || len(lm["assets"].([]any)) != 21 {
		t.Fatalf("expected 21 built-in assets, got %s", data[:200])
	}
	first := lm["assets"].([]any)[0].(map[string]any)
	if first["builtin"] != true || !strings.HasPrefix(first["url"].(string), "/api/v1/assets/ast_") {
		t.Fatalf("unexpected asset shape: %v", first)
	}
	builtinID := first["id"].(string)

	// Built-in image serving with ETag/304.
	resp, data = a.do("GET", "/api/v1/assets/"+builtinID+"/image", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if resp.Header.Get("Content-Type") != "image/png" || resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" ||
		resp.Header.Get("Access-Control-Allow-Origin") != "*" || resp.Header.Get("ETag") == "" || len(data) == 0 {
		t.Fatalf("unexpected asset image headers: %v", resp.Header)
	}
	etag := resp.Header.Get("ETag")
	resp, data = a.do("GET", "/api/v1/assets/"+builtinID+"/image", "", nil, map[string]string{"If-None-Match": etag})
	expectStatus(t, resp, data, 304)
	resp, data = a.do("GET", "/api/v1/assets/ast_unknown_00000000/image", "", nil, nil)
	expectStatus(t, resp, data, 404)

	// Upload a single PNG.
	img1 := solidPNG(t, 40, 40, color.RGBA{10, 120, 200, 255})
	ct, body := multipartBody(t, map[string]string{"site_id": site.ID, "category": "animals", "pack": "my-pack", "label": "Blue thing"}, "file", "blue.png", img1)
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 201)
	um := decode(t, data)
	if um["imported"].(float64) != 1 || um["skipped"].(float64) != 0 {
		t.Fatalf("unexpected upload result: %s", data)
	}
	up := um["assets"].([]any)[0].(map[string]any)
	uploadedID := up["id"].(string)
	if up["label"] != "Blue thing" || up["category"] != "animals" || up["width"].(float64) != 40 || up["builtin"] != false {
		t.Fatalf("unexpected uploaded asset: %v", up)
	}
	if up["site_id"] != site.ID || !strings.Contains(up["provenance"].(string), "Uploaded") {
		t.Fatalf("uploaded asset metadata missing: %v", up)
	}
	// Duplicate upload → 409.
	ct, body = multipartBody(t, map[string]string{"site_id": site.ID, "category": "animals"}, "file", "again.png", img1)
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 409)
	if errorCode(t, data) != "duplicate_asset" {
		t.Fatalf("expected duplicate_asset: %s", data)
	}
	// Uploaded image bytes are served unchanged.
	resp, data = a.do("GET", "/api/v1/assets/"+uploadedID+"/image", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if !bytes.Equal(data, img1) {
		t.Fatal("served image differs from uploaded bytes")
	}

	// Rejections: SVG (415), executable (415), oversized (413), missing fields.
	ct, body = multipartBody(t, map[string]string{"site_id": site.ID}, "file", "x.svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 415)
	if errorCode(t, data) != "unsupported_media_type" {
		t.Fatalf("expected unsupported_media_type: %s", data)
	}
	ct, body = multipartBody(t, map[string]string{"site_id": site.ID}, "file", "tool.sh", []byte("#!/bin/sh\necho hi\n"))
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 415)
	huge := noisePNG(t, 64, 64)
	if len(huge) <= 4096 {
		t.Fatalf("test image should exceed the 4096 byte limit, got %d", len(huge))
	}
	ct, body = multipartBody(t, map[string]string{"site_id": site.ID}, "file", "huge.png", huge)
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 413)
	if errorCode(t, data) != "payload_too_large" {
		t.Fatalf("expected payload_too_large: %s", data)
	}
	ct, body = multipartBody(t, map[string]string{"category": "animals"}, "file", "x.png", solidPNG(t, 20, 20, color.RGBA{1, 2, 3, 255}))
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 400)
	ct, body = multipartBody(t, map[string]string{"site_id": "site_missing"}, "file", "x.png", solidPNG(t, 20, 20, color.RGBA{1, 2, 3, 255}))
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 404)
	ct, body = multipartBody(t, map[string]string{"site_id": site.ID}, "", "", nil)
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 400)

	// ZIP import: two valid images (under the 4KB limit), one traversal entry.
	z1 := solidPNG(t, 28, 28, color.RGBA{100, 200, 50, 255})
	z2 := solidPNG(t, 29, 29, color.RGBA{50, 200, 120, 255})
	zipData := makeTestZip(t, map[string][]byte{
		"pack/one.png": z1, "pack/two.png": z2, "../evil.png": solidPNG(t, 30, 30, color.RGBA{9, 9, 9, 255}),
	})
	ct, body = multipartBody(t, map[string]string{"site_id": site.ID, "category": "food", "pack": "zip-pack"}, "file", "collection.zip", zipData)
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 201)
	zm := decode(t, data)
	if zm["imported"].(float64) != 2 || zm["skipped"].(float64) != 1 || len(zm["errors"].([]any)) != 1 {
		t.Fatalf("unexpected zip result: %s", data)
	}
	// ZIP with nothing importable → 422 no_valid_assets with details.
	badZip := makeTestZip(t, map[string][]byte{"notes.txt": []byte("hello"), "evil.sh": []byte("#!/bin/sh")})
	ct, body = multipartBody(t, map[string]string{"site_id": site.ID}, "file", "bad.zip", badZip)
	resp, data = a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 422)
	if errorCode(t, data) != "no_valid_assets" {
		t.Fatalf("expected no_valid_assets: %s", data)
	}

	// Site asset listing and quota.
	resp, data = a.json("GET", "/api/v1/admin/assets?site_id="+site.ID+"&scope=site&limit=100", nil, nil)
	expectStatus(t, resp, data, 200)
	sm := decode(t, data)
	if sm["total"].(float64) != 3 || sm["quota"].(map[string]any)["used"].(float64) != 3 || sm["quota"].(map[string]any)["limit"].(float64) != 10 {
		t.Fatalf("unexpected site assets listing: total=%v quota=%v", sm["total"], sm["quota"])
	}
	// all scope for a site includes built-ins + uploads.
	resp, data = a.json("GET", "/api/v1/admin/assets?site_id="+site.ID+"&scope=all&limit=100", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["total"].(float64) != 24 {
		t.Fatalf("expected 24 assets in scope=all, got %v", decode(t, data)["total"])
	}
	// Category and query filters.
	resp, data = a.json("GET", "/api/v1/admin/assets?site_id="+site.ID+"&scope=all&category=food&limit=100", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["total"].(float64) != 5 { // 3 built-in food + 2 zip imports
		t.Fatalf("expected 5 food assets, got %v", decode(t, data)["total"])
	}
	resp, data = a.json("GET", "/api/v1/admin/assets?scope=builtin&q=clock&limit=100", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["total"].(float64) != 1 {
		t.Fatalf("expected one clock asset, got %v", decode(t, data)["total"])
	}
	resp, data = a.json("GET", "/api/v1/admin/assets?scope=site", nil, nil)
	expectStatus(t, resp, data, 400)
	resp, data = a.json("GET", "/api/v1/admin/assets?scope=bogus", nil, nil)
	expectStatus(t, resp, data, 400)

	// Deletion rules.
	resp, data = a.json("DELETE", "/api/v1/admin/assets/"+builtinID+"?site_id="+site.ID, nil, auth)
	expectStatus(t, resp, data, 403)
	if errorCode(t, data) != "builtin_asset_readonly" {
		t.Fatalf("expected builtin_asset_readonly: %s", data)
	}
	resp, data = a.json("DELETE", "/api/v1/admin/assets/"+uploadedID+"?site_id="+other.ID, nil, auth)
	expectStatus(t, resp, data, 404)
	resp, data = a.json("DELETE", "/api/v1/admin/assets/"+uploadedID, nil, auth)
	expectStatus(t, resp, data, 400)
	resp, data = a.json("DELETE", "/api/v1/admin/assets/"+uploadedID+"?site_id="+site.ID, nil, auth)
	expectStatus(t, resp, data, 204)
	resp, data = a.do("GET", "/api/v1/assets/"+uploadedID+"/image", "", nil, nil)
	expectStatus(t, resp, data, 404)
	entries, _ := os.ReadDir(filepath.Join(a.cfg.Assets.Dir, "uploads", site.ID))
	if len(entries) != 2 {
		t.Fatalf("expected uploaded file to be removed from disk, %d files remain", len(entries))
	}
}

func TestAdminInsightsAndPassword(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	auth := map[string]string{"X-CSRF-Token": csrf}
	site := a.createSite(csrf, "Insights", map[string]any{
		"challenge": map[string]any{"interactive_order": []string{"arithmetic"}, "arithmetic": map[string]any{"operations": []string{"add"}}},
	})

	// One passive approval and one bot challenge.
	resp, data := a.json("POST", "/api/v1/challenges", chromePayload(site.PublicKey), chromeHeaders(""))
	expectStatus(t, resp, data, 200)
	resp, data = a.json("POST", "/api/v1/challenges", botPayload(site.PublicKey), botHeaders(""))
	expectStatus(t, resp, data, 200)

	// Analytics 24h.
	resp, data = a.json("GET", "/api/v1/admin/analytics?site_id="+site.ID+"&range=24h", nil, nil)
	expectStatus(t, resp, data, 200)
	var an domain.Analytics
	if err := json.Unmarshal(data, &an); err != nil {
		t.Fatal(err)
	}
	if an.Range != "24h" || an.Interval != "hour" || len(an.Series) != 25 || an.Series[0].T%3600000 != 0 {
		t.Fatalf("unexpected series shape: range=%s interval=%s len=%d", an.Range, an.Interval, len(an.Series))
	}
	if an.Totals.Requests != 2 || an.Totals.ChallengesIssued != 1 || an.Totals.PassiveApproved != 1 || an.Totals.Verified != 0 {
		t.Fatalf("unexpected totals: %+v", an.Totals)
	}
	var sumReq, sumVer, sumFailed, sumBlocked, sumRL int
	for _, p := range an.Series {
		sumReq += p.Requests
		sumVer += p.Verified
		sumFailed += p.Failed
		sumBlocked += p.Blocked
		sumRL += p.RateLimited
	}
	if sumReq != an.Totals.Requests || sumVer != an.Totals.Verified || sumFailed != an.Totals.Failed || sumBlocked != an.Totals.Blocked || sumRL != an.Totals.RateLimited {
		t.Fatalf("series sums do not match totals: %+v vs %+v", an.Series, an.Totals)
	}
	if len(an.ChallengeTypes) != 1 || an.ChallengeTypes[0].Type != "arithmetic" || an.ChallengeTypes[0].Issued != 1 {
		t.Fatalf("unexpected challenge types: %+v", an.ChallengeTypes)
	}
	if len(an.RiskBands) == 0 || len(an.TopActions) == 0 || an.TopActions[0].Action != "signup" || an.TopActions[0].Count != 2 {
		t.Fatalf("unexpected risk bands/top actions: %+v %+v", an.RiskBands, an.TopActions)
	}
	if an.RateLimitEvents != 0 {
		t.Fatalf("expected no rate limit events, got %d", an.RateLimitEvents)
	}

	// Other ranges and validation.
	for rng, wantBuckets := range map[string]int{"7d": 8, "30d": 31} {
		resp, data = a.json("GET", "/api/v1/admin/analytics?site_id="+site.ID+"&range="+rng, nil, nil)
		expectStatus(t, resp, data, 200)
		var x domain.Analytics
		_ = json.Unmarshal(data, &x)
		if x.Interval != "day" || len(x.Series) != wantBuckets || x.Range != rng {
			t.Fatalf("range %s: unexpected series len=%d interval=%s", rng, len(x.Series), x.Interval)
		}
	}
	resp, data = a.json("GET", "/api/v1/admin/analytics?range=1y", nil, nil)
	expectStatus(t, resp, data, 400)
	resp, data = a.json("GET", "/api/v1/admin/analytics?site_id=site_missing", nil, nil)
	expectStatus(t, resp, data, 404)
	// No site filter = all sites.
	resp, data = a.json("GET", "/api/v1/admin/analytics?range=24h", nil, nil)
	expectStatus(t, resp, data, 200)

	// Risk decisions (wait for queued audit entries to be persisted).
	a.flush()
	resp, data = a.json("GET", "/api/v1/admin/risk/decisions?site_id="+site.ID+"&limit=10", nil, nil)
	expectStatus(t, resp, data, 200)
	decisions := decode(t, data)["decisions"].([]any)
	if len(decisions) < 2 {
		t.Fatalf("expected at least 2 risk decisions, got %d", len(decisions))
	}
	d0 := decisions[0].(map[string]any)
	if len(d0["signals"].([]any)) == 0 || d0["score"] == nil || d0["band"] == "" || d0["action"] == "" {
		t.Fatalf("risk decision missing signals/score: %v", d0)
	}
	// Each signal has the explainability fields.
	sig := d0["signals"].([]any)[0].(map[string]any)
	for _, key := range []string{"name", "category", "confidence", "available", "explanation", "disposition", "points"} {
		if _, ok := sig[key]; !ok {
			t.Fatalf("signal missing %q: %v", key, sig)
		}
	}

	// Security posture and audit log.
	resp, data = a.json("GET", "/api/v1/admin/security", nil, nil)
	expectStatus(t, resp, data, 200)
	sec := decode(t, data)
	posture := sec["posture"].(map[string]any)
	if posture["environment"] != "development" || posture["admin_username"] != "admin" || posture["cookie_samesite"] != "Strict" ||
		posture["version"] != "test-version" || posture["token_ttl_seconds"].(float64) != 120 {
		t.Fatalf("unexpected security posture: %v", posture)
	}
	if _, ok := posture["rate_limits"].(map[string]any)["challenge_per_minute_ip"]; !ok {
		t.Fatalf("rate limits missing: %v", posture)
	}
	audit := sec["audit"].([]any)
	if len(audit) == 0 {
		t.Fatal("expected audit entries")
	}
	if _, ok := audit[0].(map[string]any)["event"]; !ok {
		t.Fatalf("audit entry malformed: %v", audit[0])
	}

	// Password change.
	resp, data = a.json("POST", "/api/v1/admin/password", map[string]string{"current_password": "wrong", "new_password": "a-brand-new-password"}, auth)
	expectStatus(t, resp, data, 401)
	resp, data = a.json("POST", "/api/v1/admin/password", map[string]string{"current_password": testAdminPassword, "new_password": "short"}, auth)
	expectStatus(t, resp, data, 422)
	resp, data = a.json("POST", "/api/v1/admin/password", map[string]string{"current_password": testAdminPassword, "new_password": "a-brand-new-password"}, auth)
	expectStatus(t, resp, data, 200)
	// Current session still works; old password fails, new password works after logout.
	resp, data = a.json("GET", "/api/v1/admin/me", nil, nil)
	expectStatus(t, resp, data, 200)
	resp, data = a.json("POST", "/api/v1/admin/logout", nil, auth)
	expectStatus(t, resp, data, 200)
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": testAdminPassword}, nil)
	expectStatus(t, resp, data, 401)
	resp, data = a.json("POST", "/api/v1/admin/login", map[string]string{"username": "admin", "password": "a-brand-new-password"}, nil)
	expectStatus(t, resp, data, 200)
	resp, data = a.json("GET", "/api/v1/admin/security", nil, nil)
	expectStatus(t, resp, data, 200)
	if decode(t, data)["posture"].(map[string]any)["admin_password_source"] != "database" {
		t.Fatalf("password source should be database after change: %s", data[:200])
	}
}

func TestDeleteSiteRemovesUploadedFiles(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "Delete Me", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}

	ct, body := multipartBody(t, map[string]string{"site_id": site.ID, "category": "animals"}, "file", "one.png", solidPNG(t, 24, 24, color.RGBA{9, 80, 200, 255}))
	resp, data := a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 201)

	uploadDir := filepath.Join(a.cfg.Assets.Dir, "uploads", site.ID)
	entries, err := os.ReadDir(uploadDir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected uploaded file under %s, got %v (err %v)", uploadDir, entries, err)
	}

	resp, data = a.do("DELETE", "/api/v1/admin/sites/"+site.ID, "", nil, auth)
	expectStatus(t, resp, data, 204)
	if _, err := os.Stat(uploadDir); !os.IsNotExist(err) {
		t.Fatalf("upload directory should be removed with the site, stat err = %v", err)
	}
}

func TestUploadPackZipManifest(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "Pack Site", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}

	manifest := `{"format":"verity-pack/1","pack":"test-pack","title":"Test Pack","license":"CC0 1.0",
		"attribution":"Test","assets":[
			{"file":"tiles/animals/cat.png","label":"Cat","category":"animals","license":"CC0 1.0","source":"https://example.test/cat"},
			{"file":"tiles/food/pie.png","label":"Pie","category":"food","source":"https://example.test/pie"}
		]}`
	zipData := makeTestZip(t, map[string][]byte{
		"pack.json":             []byte(manifest),
		"CREDITS.md":            []byte("# credits"),
		"tiles/animals/cat.png": solidPNG(t, 20, 20, color.RGBA{200, 80, 40, 255}),
		"tiles/food/pie.png":    solidPNG(t, 21, 21, color.RGBA{240, 180, 30, 255}),
		"tiles/objects/hat.png": solidPNG(t, 22, 22, color.RGBA{40, 120, 200, 255}),
	})
	ct, body := multipartBody(t, map[string]string{"site_id": site.ID, "category": "custom", "pack": "form-pack"}, "file", "test-pack.zip", zipData)
	resp, data := a.do("POST", "/api/v1/admin/assets", ct, body, auth)
	expectStatus(t, resp, data, 201)
	out := decode(t, data)
	if out["imported"] != float64(3) || out["skipped"] != float64(0) {
		t.Fatalf("expected 3 imported, 0 skipped; got %s", data)
	}
	assets := out["assets"].([]any)
	byLabel := map[string]map[string]any{}
	for _, raw := range assets {
		m := raw.(map[string]any)
		byLabel[m["label"].(string)] = m
	}
	cat := byLabel["Cat"]
	if cat["category"] != "animals" || cat["pack"] != "test-pack" || cat["license"] != "CC0 1.0" || cat["provenance"] != "https://example.test/cat" {
		t.Fatalf("unexpected Cat asset: %v", cat)
	}
	pie := byLabel["Pie"]
	if pie["category"] != "food" || pie["license"] != "CC0 1.0" || pie["provenance"] != "https://example.test/pie" {
		t.Fatalf("unexpected Pie asset: %v", pie)
	}
	hat := byLabel["hat"]
	if hat["category"] != "custom" || hat["pack"] != "test-pack" || hat["license"] != "CC0 1.0" || hat["provenance"] != "Verity pack test-pack" {
		t.Fatalf("unexpected unlisted asset: %v", hat)
	}
	// The stored rows keep the manifest metadata.
	list := decode(t, func() []byte {
		r, d := a.do("GET", "/api/v1/admin/assets?site_id="+site.ID+"&scope=site&limit=50", "", nil, nil)
		expectStatus(t, r, d, 200)
		return d
	}())
	total := int(list["total"].(float64))
	if total != 3 {
		t.Fatalf("expected 3 listed assets, got %d", total)
	}
}

func TestSecurityTxtAdminAssetsAndCORSBoundaries(t *testing.T) {
	a := newAPITest(t, nil)

	// RFC 9116 security contact.
	resp, data := a.do("GET", "/.well-known/security.txt", "", nil, nil)
	expectStatus(t, resp, data, 200)
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") ||
		!strings.Contains(string(data), "Contact: https://github.com/vaproh/verity/security/advisories/new") ||
		!strings.Contains(string(data), "Expires: ") {
		t.Fatalf("unexpected security.txt: headers=%v body=%s", resp.Header, data)
	}

	// Siteverify is server-to-server: no CORS preflight and no CORS headers.
	req, _ := http.NewRequest(http.MethodOptions, a.baseURL+"/api/v1/siteverify", nil)
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	pre, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(pre.Body)
	pre.Body.Close()
	if pre.StatusCode != http.StatusNotFound || pre.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("siteverify preflight must not grant CORS: status=%d hdrs=%v", pre.StatusCode, pre.Header)
	}
	resp, data = a.json("POST", "/api/v1/siteverify", map[string]string{"secret": "vsk_x", "response": "vfy_x"}, map[string]string{"Origin": "https://evil.example"})
	if resp.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("siteverify must not reflect CORS origins: %v", resp.Header)
	}

	// Console HTML references content-versioned assets; assets are immutable.
	resp, data = a.do("GET", "/admin/", "", nil, nil)
	expectStatus(t, resp, data, 200)
	html := string(data)
	if !strings.Contains(html, "./app.js?v=") || !strings.Contains(html, "./app.css?v=") {
		t.Fatalf("admin index must version its assets: %s", html[:min(len(html), 400)])
	}
	if resp.Header.Get("Cache-Control") != "no-cache" || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("admin index headers: %v", resp.Header)
	}
	var jsURL string
	for _, field := range strings.Fields(html) {
		if i := strings.Index(field, "./app.js?v="); i >= 0 {
			jsURL = "/admin/" + strings.Trim(field[i+2:], `"'>`)
			break
		}
	}
	if jsURL == "" {
		t.Fatalf("could not find versioned app.js URL in %s", html)
	}
	resp, data = a.do("GET", jsURL, "", nil, nil)
	expectStatus(t, resp, data, 200)
	if !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") || resp.Header.Get("ETag") == "" {
		t.Fatalf("versioned asset headers: %v", resp.Header)
	}
}

func TestAdminHostRestriction(t *testing.T) {
	a := newAPITest(t, func(c *config.Config) { c.Admin.Host = "admin.example.test" })
	hostReq := func(method, path, host string, body any) (*http.Response, []byte, http.Header) {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, a.baseURL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		return resp, data, resp.Header
	}

	// Admin pages on an alias host redirect to the canonical admin host.
	resp, _, hdr := hostReq("GET", "/admin/", "captcha.example.test", nil)
	if resp.StatusCode != http.StatusFound || hdr.Get("Location") != "http://admin.example.test/admin/" {
		t.Fatalf("alias admin page: status=%d location=%q", resp.StatusCode, hdr.Get("Location"))
	}
	// Admin API on an alias host is hidden (404, no auth challenge).
	resp, data, _ := hostReq("GET", "/api/v1/admin/login/config", "captcha.example.test", nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("alias admin API: status=%d body=%s", resp.StatusCode, data)
	}
	resp, data, _ = hostReq("POST", "/api/v1/admin/login", "captcha.example.test", map[string]string{"username": "admin", "password": "x"})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("alias admin API POST: status=%d body=%s", resp.StatusCode, data)
	}
	// Public endpoints keep working on the alias host.
	resp, data, _ = hostReq("GET", "/health", "captcha.example.test", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("alias health: status=%d body=%s", resp.StatusCode, data)
	}
	// Canonical host serves the console and API normally.
	resp, data, _ = hostReq("GET", "/admin/", "admin.example.test", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), "Verity Console") {
		t.Fatalf("canonical admin: status=%d body=%s", resp.StatusCode, data[:min(len(data), 120)])
	}
	resp, data, _ = hostReq("GET", "/api/v1/admin/login/config", "admin.example.test", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("canonical admin config: status=%d body=%s", resp.StatusCode, data)
	}
}

func TestForcedChallengeSiteConfig(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "Forced Challenge", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}

	create := func() map[string]any {
		t.Helper()
		resp, data := a.pubJSON("POST", "/api/v1/challenges", chromePayload(site.PublicKey), chromeHeaders(""))
		expectStatus(t, resp, data, 200)
		return decode(t, data)
	}
	// Default behaviour: a clean browser is approved passively.
	if m := create(); m["status"] != "verified" {
		t.Fatalf("expected passive approval by default, got %s", m)
	}

	patchForce := func(value string, extra map[string]any) (*http.Response, []byte) {
		t.Helper()
		ch := map[string]any{"force_challenge": value}
		for k, v := range extra {
			ch[k] = v
		}
		return a.json("PATCH", "/api/v1/admin/sites/"+site.ID, map[string]any{"config": map[string]any{"challenge": ch}}, auth)
	}

	// Always require a specific provider (image), even for a clean browser.
	// The test asset pack only has three tiles per category, so use a 6-tile
	// select_category grid (odd-one-out needs more tiles per category).
	resp, data := patchForce("image", map[string]any{"image": map[string]any{"mode": "select_category", "grid_size": 6}})
	expectStatus(t, resp, data, 200)
	if got := decode(t, data)["config"].(map[string]any)["challenge"].(map[string]any)["force_challenge"]; got != "image" {
		t.Fatalf("force_challenge not persisted: %s", data)
	}
	for i := 0; i < 2; i++ { // twice to rule out coincidence from the order list
		m := create()
		if m["status"] != "challenge" {
			t.Fatalf("forced image must not pass passively: %s", m)
		}
		ch := m["challenge"].(map[string]any)
		if ch["type"] != "image" || ch["payload"] == nil {
			t.Fatalf("expected image challenge, got %s", m)
		}
	}

	// Forced PoW.
	resp, data = patchForce("pow", nil)
	expectStatus(t, resp, data, 200)
	if m := create(); m["status"] != "challenge" || m["challenge"].(map[string]any)["type"] != "pow" {
		t.Fatalf("expected forced pow challenge, got %s", m)
	}

	// Forced auto uses the interactive order.
	resp, data = patchForce("auto", nil)
	expectStatus(t, resp, data, 200)
	if m := create(); m["status"] != "challenge" {
		t.Fatalf("expected forced auto challenge, got %s", m)
	} else if typ := m["challenge"].(map[string]any)["type"]; typ != "arithmetic" && typ != "image" && typ != "text" {
		t.Fatalf("forced auto picked unexpected provider %v", typ)
	}

	// Validation mirrors the server rules.
	resp, data = patchForce("bogus", nil)
	expectStatus(t, resp, data, 422)
	if errorCode(t, data) != "validation_failed" || !strings.Contains(string(data), "force_challenge") {
		t.Fatalf("expected force_challenge validation error: %s", data)
	}
	resp, data = patchForce("audio", map[string]any{"audio_alternative": false})
	expectStatus(t, resp, data, 422)
	if !strings.Contains(string(data), "audio_alternative") {
		t.Fatalf("expected audio_alternative validation error: %s", data)
	}
	// Forced audio works when the audio alternative is enabled.
	resp, data = patchForce("audio", map[string]any{"audio_alternative": true})
	expectStatus(t, resp, data, 200)
	if m := create(); m["status"] != "challenge" || m["challenge"].(map[string]any)["type"] != "audio" {
		t.Fatalf("expected forced audio challenge, got %s", m)
	}
}

func TestImageAssetPackSelection(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	site := a.createSite(csrf, "Pack Site", nil)
	auth := map[string]string{"X-CSRF-Token": csrf}

	// Site detail exposes the available asset packs.
	resp, data := a.json("GET", "/api/v1/admin/sites/"+site.ID, nil, nil)
	expectStatus(t, resp, data, 200)
	packs, _ := decode(t, data)["packs"].([]any)
	foundPacks := map[string]bool{}
	for _, p := range packs {
		foundPacks[p.(string)] = true
	}
	for _, want := range []string{"animals", "food", "household"} {
		if !foundPacks[want] {
			t.Fatalf("site detail packs missing %q: %v", want, packs)
		}
	}

	patchCfg := func(image map[string]any) (*http.Response, []byte) {
		t.Helper()
		return a.json("PATCH", "/api/v1/admin/sites/"+site.ID, map[string]any{
			"config": map[string]any{"challenge": map[string]any{"force_challenge": "image", "image": image}},
		}, auth)
	}
	// Unknown packs are rejected at save time.
	resp, data = patchCfg(map[string]any{"mode": "select_category", "grid_size": 6, "packs": []string{"does-not-exist"}})
	expectStatus(t, resp, data, 422)
	if errorCode(t, data) != "validation_failed" || !strings.Contains(string(data), "challenge.image.packs") {
		t.Fatalf("expected pack validation error: %s", data)
	}
	// Restricted to the animals + food packs; test pack has 3 tiles per category.
	resp, data = patchCfg(map[string]any{"mode": "select_category", "grid_size": 6, "packs": []string{"animals", "food"}})
	expectStatus(t, resp, data, 200)
	imgCfg := decode(t, data)["config"].(map[string]any)["challenge"].(map[string]any)["image"].(map[string]any)
	if got := imgCfg["packs"].([]any); len(got) != 2 || got[0] != "animals" || got[1] != "food" {
		t.Fatalf("packs not persisted: %v", got)
	}

	// Issued image challenges only draw tiles from the selected packs.
	for i := 0; i < 5; i++ {
		resp, data = a.pubJSON("POST", "/api/v1/challenges", chromePayload(site.PublicKey), chromeHeaders(""))
		expectStatus(t, resp, data, 200)
		m := decode(t, data)
		if m["status"] != "challenge" {
			t.Fatalf("expected forced image challenge, got %s", m)
		}
		ch := m["challenge"].(map[string]any)
		if ch["type"] != "image" {
			t.Fatalf("expected image challenge, got %v", ch["type"])
		}
		payload := ch["payload"].(map[string]any)
		tiles := payload["tiles"].([]any)
		if len(tiles) == 0 {
			t.Fatalf("image challenge has no tiles: %s", m)
		}
		for _, raw := range tiles {
			img := raw.(map[string]any)["image"].(string)
			const marker = "/api/v1/assets/"
			idx := strings.Index(img, marker)
			if idx < 0 {
				t.Fatalf("unexpected tile URL %q", img)
			}
			id := strings.TrimSuffix(img[idx+len(marker):], "/image")
			if strings.HasPrefix(id, "alt_") {
				resolved, ok := a.engine.ResolveAssetAlias(id)
				if !ok {
					t.Fatalf("opaque tile alias %q did not resolve", id)
				}
				id = resolved
			}
			asset, gerr := a.store.GetAsset(context.Background(), id)
			if gerr != nil {
				t.Fatalf("tile asset %q not found: %v", id, gerr)
			}
			if asset.Pack != "animals" && asset.Pack != "food" {
				t.Fatalf("tile asset pack = %q, want animals or food (asset %s)", asset.Pack, id)
			}
		}
	}

	// Clearing packs restores all packs.
	resp, data = patchCfg(map[string]any{"packs": []string{}})
	expectStatus(t, resp, data, 200)
	if got := decode(t, data)["config"].(map[string]any)["challenge"].(map[string]any)["image"].(map[string]any)["packs"]; got != nil {
		if arr, ok := got.([]any); !ok || len(arr) != 0 {
			t.Fatalf("expected empty packs after clear, got %v", got)
		}
	}
	// Sites without pack restrictions keep working with normal mixed image challenges.
	resp, data = patchCfg(map[string]any{"packs": []string{}, "mode": "mixed", "grid_size": 4})
	expectStatus(t, resp, data, 200)
}
