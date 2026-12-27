package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/pq"
)

func newGateWithLogger(t *testing.T, modify func(*config), logger *log.Logger) *testEnv {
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
	g, err := newGate(cfg, logger)
	if err != nil {
		t.Fatalf("newGate: %v", err)
	}
	return &testEnv{cfg: cfg, handler: g, verity: mv, upstream: up}
}

func writePolicyFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func serveFrom(h http.Handler, method, target, remote string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = remote
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func signDecision(secret []byte, method, path, decision string) string {
	return pq.MAC(secret, method+"\n"+path+"\n"+decision)
}

func TestConfigNewEnvFlagsAndValidation(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"VERITY_GATE_UPSTREAM":      "http://127.0.0.1:3000",
			"VERITY_GATE_VERITY_URL":    "https://verity.example.com",
			"VERITY_GATE_SITE_KEY":      "pub_key",
			"VERITY_GATE_SECRET_KEY":    "vsk_secret",
			"VERITY_GATE_COOKIE_SECRET": "0123456789abcdef0123456789abcdef",
		}
	}
	env := base()
	env["VERITY_GATE_MODE"] = "decision"
	env["VERITY_GATE_MAZE"] = "true"
	env["VERITY_GATE_MAZE_ON_BLOCK"] = "on"
	env["VERITY_GATE_POLICY_FILE"] = writePolicyFile(t, "rules:\n  - path_prefix: /x\n    action: allow\n")
	env["VERITY_GATE_TRUSTED_PATHS"] = "/health, /static "
	env["VERITY_GATE_TRUSTED_AGENTS"] = "GoodBot, NiceCrawler"
	env["VERITY_GATE_TRUSTED_IPS"] = "10.0.0.0/8,192.0.2.1"
	env["VERITY_GATE_AI_ROBOTS_FILE"] = "/tmp/ai-robots.txt"
	env["VERITY_GATE_ALLOWED_HOSTS"] = "app.example.com, www.example.com"
	env["VERITY_GATE_FIREWALL_LOG"] = "/tmp/gate-firewall.log"

	cfg, err := loadConfig(nil, envGetter(env), io.Discard)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Mode != "decision" || !cfg.Maze || !cfg.MazeOnBlock {
		t.Errorf("mode/maze flags wrong: %+v", cfg)
	}
	if len(cfg.TrustedPaths) != 2 || cfg.TrustedPaths[0] != "/health" || len(cfg.TrustedAgents) != 2 ||
		len(cfg.TrustedIPs) != 2 || len(cfg.AllowedHosts) != 2 {
		t.Errorf("comma lists parsed wrong: %+v", cfg)
	}
	if cfg.Policy == nil || len(cfg.Policy.Rules) != 1 || cfg.Policy.Rules[0].Action != "allow" {
		t.Errorf("policy not loaded: %+v", cfg.Policy)
	}
	if cfg.AIRobotsFile != "/tmp/ai-robots.txt" || cfg.FirewallLog != "/tmp/gate-firewall.log" {
		t.Errorf("paths not parsed: %+v", cfg)
	}

	// Flags override the new env defaults.
	cfg, err = loadConfig([]string{
		"-mode", "wall",
		"-maze=false",
		"-maze-on-block=false",
		"-trusted-ips", "203.0.113.0/24",
	}, envGetter(env), io.Discard)
	if err != nil {
		t.Fatalf("loadConfig flags: %v", err)
	}
	if cfg.Mode != "wall" || cfg.Maze || cfg.MazeOnBlock || len(cfg.TrustedIPs) != 1 || cfg.TrustedIPs[0] != "203.0.113.0/24" {
		t.Errorf("flag overrides not applied: %+v", cfg)
	}

	// forward_auth is accepted as a decision alias.
	env["VERITY_GATE_MODE"] = "forward_auth"
	cfg, err = loadConfig(nil, envGetter(env), io.Discard)
	if err != nil || cfg.Mode != "forward_auth" {
		t.Fatalf("forward_auth mode: cfg=%+v err=%v", cfg, err)
	}
	g, err := newGate(cfg, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatalf("newGate forward_auth: %v", err)
	}
	if !g.decisionMode() {
		t.Error("forward_auth should behave like decision mode")
	}

	bad := []struct {
		name string
		env  func(map[string]string)
		args []string
	}{
		{"bad mode", func(m map[string]string) { m["VERITY_GATE_MODE"] = "proxy" }, nil},
		{"bad maze bool", func(m map[string]string) { m["VERITY_GATE_MAZE"] = "maybe" }, nil},
		{"bad trusted ip", func(m map[string]string) { m["VERITY_GATE_TRUSTED_IPS"] = "not-a-cidr" }, nil},
		{"missing policy file", func(m map[string]string) { m["VERITY_GATE_POLICY_FILE"] = "/nonexistent/policy.yaml" }, nil},
		{"bad policy action", func(m map[string]string) {
			m["VERITY_GATE_POLICY_FILE"] = writePolicyFile(t, "rules:\n  - action: explode\n")
		}, nil},
	}
	for _, tc := range bad {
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

func TestPolicyParsingYAMLAndJSON(t *testing.T) {
	yamlPolicy := `
rules:
  - match:
      user_agent_contains: [BadBot, "Crawler"]
      path_prefix: /private
      method: get
      header:
        X-Test: yes
    action: block
  - match:
      country: BR
      cidr: 10.0.0.0/8
    action: maze
  - path_prefix: /public
    action: allow
`
	p, err := parsePolicy([]byte(yamlPolicy))
	if err != nil {
		t.Fatalf("parsePolicy YAML: %v", err)
	}
	if len(p.Rules) != 3 {
		t.Fatalf("rules = %d, want 3", len(p.Rules))
	}
	if p.Rules[0].Action != "block" || p.Rules[1].Action != "maze" || p.Rules[2].Action != "allow" {
		t.Errorf("actions = %+v", p.Rules)
	}
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/private/x", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 BadBot/1")
	req.Header.Set("X-Test", "yes")
	if !p.Rules[0].Match.matches(req, false) {
		t.Error("first rule should match")
	}
	req.Header.Del("X-Test")
	if p.Rules[0].Match.matches(req, false) {
		t.Error("first rule should not match without header")
	}
	req2 := httptest.NewRequest(http.MethodPost, "http://app.example.com/other", nil)
	req2.RemoteAddr = "10.1.2.3:1234"
	req2.Header.Set("CF-IPCountry", "br")
	if p.Rules[1].Match.matches(req2, false) {
		t.Error("country must not match without trusted proxy")
	}
	if !p.Rules[1].Match.matches(req2, true) {
		t.Error("country+cidr rule should match with trusted proxy")
	}
	req3 := httptest.NewRequest(http.MethodPost, "http://app.example.com/elsewhere", nil)
	if p.Rules[1].Match.matches(req3, true) {
		t.Error("country+cidr rule should not match missing country")
	}
	req4 := httptest.NewRequest(http.MethodPost, "http://app.example.com/other", nil)
	req4.RemoteAddr = "10.1.2.3:1234"
	if p.Rules[1].Match.matches(req4, true) {
		t.Error("country+cidr rule should not match without country")
	}
	// The third rule uses a flat path_prefix.
	req5 := httptest.NewRequest(http.MethodGet, "http://app.example.com/public/doc", nil)
	if !p.Rules[2].Match.matches(req5, false) {
		t.Error("flat path_prefix rule should match")
	}

	jsonPolicy := `{
	  "rules": [
	    {
	      "match": {
	        "user_agent_contains": "JSONBot",
	        "path_prefix": "/api",
	        "method": "POST",
	        "header": {"X-Key": "secret"}
	      },
	      "action": "challenge"
	    }
	  ]
	}`
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(jsonPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	jp, err := loadPolicyFile(path)
	if err != nil {
		t.Fatalf("loadPolicyFile JSON: %v", err)
	}
	if len(jp.Rules) != 1 || jp.Rules[0].Action != "challenge" {
		t.Fatalf("JSON policy = %+v", jp)
	}
	jr := httptest.NewRequest(http.MethodPost, "http://app.example.com/api/x", nil)
	jr.Header.Set("User-Agent", "JSONBot/2")
	jr.Header.Set("X-Key", "secret")
	if !jp.Rules[0].Match.matches(jr, false) {
		t.Error("JSON policy rule should match")
	}

	// Top-level policy list works too.
	listPolicy, err := parsePolicy([]byte("- user_agent_contains: X\n  action: allow\n"))
	if err != nil || len(listPolicy.Rules) != 1 {
		t.Fatalf("list policy: %+v err=%v", listPolicy, err)
	}
}

func TestDefaultWallEmbedsPoisonLinks(t *testing.T) {
	env := newTestGate(t, nil)
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{"Accept": "text/html"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "/.__vx/") || !strings.Contains(body, "vx=") {
		t.Errorf("wall missing poison links: %s", body)
	}
	if !strings.Contains(body, `href="http://app.example.com/.__vx/`) {
		t.Errorf("wall poison links are not absolute same-origin")
	}
}

func TestPolicyBlockChallengeMazeAndAllow(t *testing.T) {
	policyYAML := `
rules:
  - match:
      user_agent_contains: BadBot
      path_prefix: /private
    action: block
  - match:
      path_prefix: /challenge
    action: challenge
  - match:
      path_prefix: /maze
    action: maze
  - match:
      path_prefix: /public
    action: allow
`
	policyPath := writePolicyFile(t, policyYAML)

	t.Run("block HTML is 403 without maze", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.PolicyFile = policyPath })
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/private/x", "", map[string]string{
			"Accept":          "text/html",
			"User-Agent":      "BadBot/1.0",
			"X-Forwarded-For": "198.51.100.5",
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
		if env.upstream.Count() != 0 {
			t.Error("blocked request reached upstream")
		}
	})

	t.Run("block non-page is maze when maze enabled", func(t *testing.T) {
		env := newTestGate(t, func(c *config) {
			c.PolicyFile = policyPath
			c.Maze = true
		})
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/private/api", "", map[string]string{
			"Accept":     "application/json",
			"User-Agent": "BadBot/1.0",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 maze", rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, "Verity.render") || !strings.Contains(body, "<a href=") {
			t.Errorf("expected maze page, got: %s", body[:min(len(body), 200)])
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), "text/html") || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("maze headers wrong: %v", rec.Header())
		}
		if !strings.Contains(body, "/.__vx/") || !strings.Contains(body, "vx=") {
			t.Error("maze page missing poison links")
		}
		if env.upstream.Count() != 0 {
			t.Error("maze request reached upstream")
		}
	})

	t.Run("maze on block for html page", func(t *testing.T) {
		env := newTestGate(t, func(c *config) {
			c.PolicyFile = policyPath
			c.Maze = true
			c.MazeOnBlock = true
		})
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/private/x", "", map[string]string{
			"Accept":     "text/html",
			"User-Agent": "BadBot/1.0",
		})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<a href=") {
			t.Errorf("status=%d, want maze 200", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "Verity.render") {
			t.Error("MazeOnBlock served wall")
		}
	})

	t.Run("challenge html shows wall and passes with cookie", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.PolicyFile = policyPath })
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/challenge/x", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Verity.render") {
			t.Fatalf("challenge page did not show wall: %d", rec.Code)
		}
		cookie := signSession(env.cfg.CookieSecret, time.Now().Add(time.Minute).Unix())
		rec = serve(env.handler, http.MethodGet, "http://app.example.com/challenge/x", "", map[string]string{
			"Accept": "text/html",
			"Cookie": cookieName + "=" + cookie,
		})
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "Verity.render") {
			t.Fatalf("valid cookie did not pass challenge: %q", rec.Body.String())
		}
		reqs := env.upstream.Requests()
		if len(reqs) != 1 || reqs[0].Header.Get("X-Verity-Gate") != decisionVerified {
			t.Errorf("upstream decision = %+v", reqs)
		}
	})

	t.Run("challenge non-page uses maze when enabled", func(t *testing.T) {
		env := newTestGate(t, func(c *config) {
			c.PolicyFile = policyPath
			c.Maze = true
		})
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/challenge/api", "", map[string]string{
			"Accept": "application/json",
		})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<a href=") {
			t.Fatalf("challenge script did not get maze: %d", rec.Code)
		}
		if env.upstream.Count() != 0 {
			t.Error("challenge maze hit upstream")
		}
	})

	t.Run("maze action serves maze even for html", func(t *testing.T) {
		env := newTestGate(t, func(c *config) {
			c.PolicyFile = policyPath
			c.Maze = true
		})
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/maze/page", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<a href=") {
			t.Errorf("maze action status = %d", rec.Code)
		}
		// With maze disabled, an explicit maze action falls back to 403.
		env2 := newTestGate(t, func(c *config) { c.PolicyFile = policyPath })
		rec = serve(env2.handler, http.MethodGet, "http://app.example.com/maze/page", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusForbidden {
			t.Errorf("maze disabled status = %d, want 403", rec.Code)
		}
	})

	t.Run("explicit allow bypasses wall", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.PolicyFile = policyPath })
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/public/page", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream GET /public/page") {
			t.Fatalf("allow policy did not bypass wall: %d %q", rec.Code, rec.Body.String())
		}
		reqs := env.upstream.Requests()
		if len(reqs) != 1 || reqs[0].Header.Get("X-Verity-Gate") != decisionAllowed {
			t.Errorf("decision header = %q", reqs[0].Header.Get("X-Verity-Gate"))
		}
	})

	t.Run("first matching rule wins", func(t *testing.T) {
		path := writePolicyFile(t, `
rules:
  - path_prefix: /both
    action: block
  - path_prefix: /both
    action: allow
`)
		env := newTestGate(t, func(c *config) { c.PolicyFile = path })
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/both/x", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want first rule block 403", rec.Code)
		}
	})
}

func TestTrustedPathsAgentsAndIPs(t *testing.T) {
	t.Run("trusted path bypasses wall", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.TrustedPaths = []string{"/public"} })
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/public/page", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream GET /public/page") {
			t.Fatalf("trusted path did not bypass: %d %q", rec.Code, rec.Body.String())
		}
		reqs := env.upstream.Requests()
		if len(reqs) != 1 || reqs[0].Header.Get("X-Verity-Gate") != decisionAllowed {
			t.Errorf("decision = %q", reqs[0].Header.Get("X-Verity-Gate"))
		}
		// Other paths still wall.
		rec = serve(env.handler, http.MethodGet, "http://app.example.com/other", "", map[string]string{"Accept": "text/html"})
		if !strings.Contains(rec.Body.String(), "Verity.render") {
			t.Error("untrusted path did not wall")
		}
	})

	t.Run("trusted agent bypasses when policy allows", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.TrustedAgents = []string{"TrustedCrawler"} })
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
			"Accept":     "text/html",
			"User-Agent": "Mozilla/5.0 trustedcrawler/1.0",
		})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream GET /page") {
			t.Fatalf("trusted agent did not bypass: %d %q", rec.Code, rec.Body.String())
		}
	})

	t.Run("trusted agent does not bypass block policy", func(t *testing.T) {
		path := writePolicyFile(t, "rules:\n  - user_agent_contains: TrustedCrawler\n    action: block\n")
		env := newTestGate(t, func(c *config) {
			c.TrustedAgents = []string{"TrustedCrawler"}
			c.PolicyFile = path
		})
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
			"Accept":     "text/html",
			"User-Agent": "TrustedCrawler/1.0",
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("trusted agent bypassed block: status=%d", rec.Code)
		}
	})

	t.Run("trusted IP CIDR bypasses wall", func(t *testing.T) {
		env := newTestGate(t, func(c *config) { c.TrustedIPs = []string{"192.0.2.0/24"} })
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream GET /page") {
			t.Fatalf("trusted IP did not bypass: %d %q", rec.Code, rec.Body.String())
		}
		rec = serveFrom(env.handler, http.MethodGet, "http://app.example.com/page", "198.51.100.7:4567", map[string]string{"Accept": "text/html"})
		if !strings.Contains(rec.Body.String(), "Verity.render") {
			t.Error("untrusted IP did not wall")
		}
	})
}

func TestMazeServing(t *testing.T) {
	path := writePolicyFile(t, `
rules:
  - user_agent_contains: Bot
    action: block
  - path_prefix: /maze
    action: maze
`)
	t.Run("html page with maze action", func(t *testing.T) {
		env := newTestGate(t, func(c *config) {
			c.PolicyFile = path
			c.Maze = true
		})
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/maze/start", "", map[string]string{
			"Accept": "text/html",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, "Verity.render") || !strings.Contains(body, "<a href=\"http://app.example.com/") {
			t.Errorf("unexpected maze body: %s", body[:min(len(body), 300)])
		}
		if !strings.Contains(body, "/.__vx/") || !strings.Contains(body, "vx=") {
			t.Error("maze page missing poison links")
		}
		if strings.Contains(strings.ToLower(body), "<script") {
			t.Error("maze page should not require scripts")
		}
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("maze headers: %v", rec.Header())
		}
		if env.upstream.Count() != 0 {
			t.Error("maze page hit upstream")
		}
	})

	t.Run("block non-browser uses maze", func(t *testing.T) {
		env := newTestGate(t, func(c *config) {
			c.PolicyFile = path
			c.Maze = true
		})
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/anything", "", map[string]string{
			"Accept":     "application/json",
			"User-Agent": "SomeBot/1",
		})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<a href=") {
			t.Fatalf("block bot status=%d, want maze 200", rec.Code)
		}
		if env.upstream.Count() != 0 {
			t.Error("maze bot hit upstream")
		}
	})

	t.Run("block html bot is 403 unless maze on block", func(t *testing.T) {
		env := newTestGate(t, func(c *config) {
			c.PolicyFile = path
			c.Maze = true
		})
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
			"Accept":     "text/html",
			"User-Agent": "SomeBot/1",
		})
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d, want 403", rec.Code)
		}
		env.cfg.MazeOnBlock = true
		g, err := newGate(env.cfg, log.New(io.Discard, "", 0))
		if err != nil {
			t.Fatal(err)
		}
		rec = serve(g, http.MethodGet, "http://app.example.com/page", "", map[string]string{
			"Accept":     "text/html",
			"User-Agent": "SomeBot/1",
		})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<a href=") {
			t.Fatalf("MazeOnBlock status=%d, want maze", rec.Code)
		}
	})
}

func TestPoisonFrontierLoggingAndRateLimit(t *testing.T) {
	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "", 0)
	fwPath := filepath.Join(t.TempDir(), "firewall.log")
	env := newGateWithLogger(t, func(c *config) {
		c.Maze = true
		c.FirewallLog = fwPath
	}, logger)

	rec := serve(env.handler, http.MethodGet, "http://app.example.com/.__vx/poison-abc", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("poison path status = %d, want 404", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<a href=") {
		t.Errorf("poison path did not return maze page")
	}
	if strings.Contains(rec.Body.String(), "upstream") {
		t.Error("poison request leaked upstream body")
	}
	if got := logBuf.String(); !strings.Contains(got, "POISON_HIT ip=192.0.2.1 id=poison-abc") {
		t.Errorf("poison log = %q", got)
	}
	if env.upstream.Count() != 0 {
		t.Fatal("poison path hit upstream")
	}

	rec = serve(env.handler, http.MethodGet, "http://app.example.com/page?vx=poison-xyz", "", map[string]string{"Accept": "text/html"})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("poison query status = %d, want 404", rec.Code)
	}
	got := logBuf.String()
	if !strings.Contains(got, "POISON_HIT ip=192.0.2.1 id=poison-xyz") {
		t.Errorf("poison query not logged: %q", got)
	}
	if env.upstream.Count() != 0 {
		t.Errorf("poison query hit upstream %d times", env.upstream.Count())
	}

	// Query poison on a gate endpoint is intercepted too.
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/__gate/health?vx=poison-q", "", nil)
	if rec.Code != http.StatusNotFound {
		t.Errorf("poison query on health status = %d", rec.Code)
	}

	// Firewall log has JSON lines with ip/time/reason.
	raw, err := os.ReadFile(fwPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 3 {
		t.Fatalf("firewall lines = %d, want >= 3", len(lines))
	}
	var entry firewallEntry
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("firewall JSON: %v", err)
	}
	if entry.IP != "192.0.2.1" || entry.Reason != "poison" {
		t.Errorf("firewall entry = %+v", entry)
	}
	if _, err := time.Parse(time.RFC3339, entry.Time); err != nil {
		t.Errorf("firewall time %q: %v", entry.Time, err)
	}

	// Rate limit: 30 POISON_HIT log lines per IP per minute.
	logBuf.Reset()
	for i := 0; i < poisonLogLimit+5; i++ {
		rec = serveFrom(env.handler, http.MethodGet, "http://app.example.com/.__vx/rate-test", "203.0.113.50:1234", nil)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("rate test response %d status=%d", i, rec.Code)
		}
	}
	hitLines := 0
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		if strings.Contains(line, "POISON_HIT ip=203.0.113.50 id=rate-test") {
			hitLines++
		}
	}
	if hitLines != poisonLogLimit {
		t.Errorf("POISON_HIT log lines = %d, want %d", hitLines, poisonLogLimit)
	}

	// A different IP still logs immediately.
	rec = serveFrom(env.handler, http.MethodGet, "http://app.example.com/x?vx=other-ip", "198.51.100.9:3456", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("other ip poison status = %d", rec.Code)
	}
	if !strings.Contains(logBuf.String(), "POISON_HIT ip=198.51.100.9 id=other-ip") {
		t.Errorf("other IP poison not logged: %q", logBuf.String())
	}

	// With maze disabled, poison still returns a generic 404 and never proxies.
	env2 := newTestGate(t, nil)
	rec = serve(env2.handler, http.MethodGet, "http://app.example.com/.__vx/no-maze", "", nil)
	if rec.Code != http.StatusNotFound || env2.upstream.Count() != 0 {
		t.Errorf("no-maze poison status=%d upstream=%d", rec.Code, env2.upstream.Count())
	}

	// Log tokens are sanitized (no raw newlines from decoded query values).
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/x?vx=bad%0Aline", "198.51.100.10:3456", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("sanitize status = %d", rec.Code)
	}
	if strings.Contains(logBuf.String(), "id=bad\nline") {
		t.Error("poison id allowed raw newline in log")
	}
}

func TestAllowedHosts421AndUpstream421Raw(t *testing.T) {
	env := newTestGate(t, func(c *config) { c.AllowedHosts = []string{"app.example.com"} })
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{"Accept": "text/html"})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Verity.render") {
		t.Fatalf("allowed host failed: %d", rec.Code)
	}
	rec = serve(env.handler, http.MethodGet, "http://evil.example/page", "", map[string]string{"Accept": "text/html"})
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("host mismatch status = %d, want 421", rec.Code)
	}
	if env.upstream.Count() != 0 {
		t.Error("mismatched host reached upstream")
	}
	// Verify endpoint rejects a mismatched Host too.
	verifyHeaders := map[string]string{
		"Content-Type": "application/json",
		"Origin":       "http://evil.example",
		"Host":         "evil.example",
	}
	req := httptest.NewRequest(http.MethodPost, "http://evil.example/__gate/verify", strings.NewReader(`{"token":"vfy_x"}`))
	for k, v := range verifyHeaders {
		req.Header.Set(k, v)
	}
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("verify host mismatch status = %d, want 421", rec.Code)
	}
	if len(env.verity.Calls()) != 0 {
		t.Error("siteverify called for mismatched host")
	}
	// Host with a port still matches an allowed host without a port.
	rec = serve(env.handler, http.MethodGet, "http://app.example.com:8080/api/x", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusOK {
		t.Errorf("allowed host with port status = %d", rec.Code)
	}
}

func TestUpstream421PassesThroughRaw(t *testing.T) {
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Upstream", "raw")
		w.WriteHeader(http.StatusMisdirectedRequest)
		_, _ = io.WriteString(w, "<html>raw upstream 421</html>")
	}))
	t.Cleanup(upSrv.Close)
	upURL, _ := url.Parse(upSrv.URL)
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
	rec := serve(g, http.MethodGet, "http://app.example.com/page.html", "", map[string]string{"Accept": "application/json"})
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("status = %d, want upstream 421 raw", rec.Code)
	}
	if rec.Body.String() != "<html>raw upstream 421</html>" || rec.Header().Get("X-Upstream") != "raw" {
		t.Errorf("upstream 421 not passed raw: body=%q headers=%v", rec.Body.String(), rec.Header())
	}
}

func TestDecisionModeSignedHeadersAndEndpoint(t *testing.T) {
	policyPath := writePolicyFile(t, `
rules:
  - path_prefix: /public
    action: allow
  - path_prefix: /blocked
    action: block
  - path_prefix: /mazed
    action: maze
`)
	var logBuf bytes.Buffer
	logger := log.New(&logBuf, "", 0)
	env := newGateWithLogger(t, func(c *config) {
		c.Mode = "decision"
		c.Maze = true
		c.PolicyFile = policyPath
	}, logger)

	t.Run("unverified page is forwarded blocked, no wall", func(t *testing.T) {
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "Verity.render") || !strings.Contains(rec.Body.String(), "upstream GET /page") {
			t.Fatalf("decision mode walled or altered page: %q", rec.Body.String())
		}
		reqs := env.upstream.Requests()
		if len(reqs) != 1 {
			t.Fatalf("upstream count = %d", len(reqs))
		}
		h := reqs[0].Header
		if h.Get("X-Verity-Gate") != decisionBlocked {
			t.Errorf("X-Verity-Gate = %q, want blocked", h.Get("X-Verity-Gate"))
		}
		if h.Get("X-Verity-Gate-Sig") != signDecision(env.cfg.CookieSecret, "GET", "/page", decisionBlocked) {
			t.Errorf("X-Verity-Gate-Sig mismatch")
		}
	})

	t.Run("valid cookie forwarded verified", func(t *testing.T) {
		cookie := signSession(env.cfg.CookieSecret, time.Now().Add(time.Minute).Unix())
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
			"Accept": "text/html",
			"Cookie": cookieName + "=" + cookie,
		})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream GET /page") {
			t.Fatalf("verified decision forwarding failed: %d", rec.Code)
		}
		reqs := env.upstream.Requests()
		last := reqs[len(reqs)-1]
		if last.Header.Get("X-Verity-Gate") != decisionVerified {
			t.Errorf("X-Verity-Gate = %q", last.Header.Get("X-Verity-Gate"))
		}
		if last.Header.Get("X-Verity-Gate-Sig") != signDecision(env.cfg.CookieSecret, "GET", "/page", decisionVerified) {
			t.Error("verified signature mismatch")
		}
		if strings.Contains(last.Header.Get("Cookie"), cookieName) {
			t.Error("gate cookie leaked upstream in decision mode")
		}
	})

	t.Run("allow rule forwarded allowed", func(t *testing.T) {
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/public/doc", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		reqs := env.upstream.Requests()
		last := reqs[len(reqs)-1]
		if last.Header.Get("X-Verity-Gate") != decisionAllowed {
			t.Errorf("X-Verity-Gate = %q, want allowed", last.Header.Get("X-Verity-Gate"))
		}
		if last.Header.Get("X-Verity-Gate-Sig") != signDecision(env.cfg.CookieSecret, "GET", "/public/doc", decisionAllowed) {
			t.Error("allowed signature mismatch")
		}
	})

	t.Run("block and maze decisions are forwarded with signed headers", func(t *testing.T) {
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/blocked/page", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK {
			t.Fatalf("blocked forward status = %d", rec.Code)
		}
		reqs := env.upstream.Requests()
		last := reqs[len(reqs)-1]
		if last.Header.Get("X-Verity-Gate") != decisionBlocked ||
			last.Header.Get("X-Verity-Gate-Sig") != signDecision(env.cfg.CookieSecret, "GET", "/blocked/page", decisionBlocked) {
			t.Errorf("blocked signed headers wrong: %v", last.Header)
		}

		rec = serve(env.handler, http.MethodGet, "http://app.example.com/mazed/page", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusOK {
			t.Fatalf("mazed forward status = %d", rec.Code)
		}
		reqs = env.upstream.Requests()
		last = reqs[len(reqs)-1]
		if last.Header.Get("X-Verity-Gate") != decisionMaze ||
			last.Header.Get("X-Verity-Gate-Sig") != signDecision(env.cfg.CookieSecret, "GET", "/mazed/page", decisionMaze) {
			t.Errorf("maze signed headers wrong: %v", last.Header)
		}
	})

	t.Run("spoofed gate headers are stripped", func(t *testing.T) {
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/api/x", "", map[string]string{
			"Accept":              "application/json",
			"X-Verity-Gate":       "verified",
			"X-Verity-Gate-Sig":   "deadbeef",
			"X-Verity-Gate-Extra": "spoof",
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d", rec.Code)
		}
		reqs := env.upstream.Requests()
		last := reqs[len(reqs)-1]
		for k := range last.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-verity-gate") &&
				k != http.CanonicalHeaderKey("X-Verity-Gate") && k != http.CanonicalHeaderKey("X-Verity-Gate-Sig") {
				t.Errorf("spoofed header leaked upstream: %s", k)
			}
		}
		if last.Header.Get("X-Verity-Gate") != decisionAllowed ||
			last.Header.Get("X-Verity-Gate-Sig") != signDecision(env.cfg.CookieSecret, "GET", "/api/x", decisionAllowed) {
			t.Errorf("spoof changed signed decision: %v", last.Header)
		}
	})

	t.Run("decision endpoint 401 and 204", func(t *testing.T) {
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/__gate/decision", "", map[string]string{"Accept": "text/html"})
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("decision no cookie status = %d, want 401", rec.Code)
		}
		loc := rec.Header().Get("X-Gate-Location")
		if !strings.HasPrefix(loc, "http://app.example.com/__gate/wall?next=") {
			t.Errorf("X-Gate-Location = %q", loc)
		}
		if rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
			t.Error("decision 401 should have empty body and no-store")
		}

		cookie := signSession(env.cfg.CookieSecret, time.Now().Add(time.Minute).Unix())
		rec = serve(env.handler, http.MethodGet, "http://app.example.com/__gate/decision", "", map[string]string{
			"Accept": "text/html",
			"Cookie": cookieName + "=" + cookie,
		})
		if rec.Code != http.StatusNoContent || rec.Header().Get("X-Gate-Decision") != decisionVerified {
			t.Fatalf("decision cookie status=%d header=%q", rec.Code, rec.Header().Get("X-Gate-Decision"))
		}

		// Policy explicit allow passes via X-Original-URL / X-Original-Method.
		rec = serve(env.handler, http.MethodPost, "http://app.example.com/__gate/decision", "", map[string]string{
			"X-Original-URL":    "/public/item",
			"X-Original-Method": "POST",
		})
		if rec.Code != http.StatusNoContent || rec.Header().Get("X-Gate-Decision") != decisionAllowed {
			t.Errorf("decision allow status=%d header=%q", rec.Code, rec.Header().Get("X-Gate-Decision"))
		}

		// Policy block returns 403.
		rec = serve(env.handler, http.MethodGet, "http://app.example.com/__gate/decision", "", map[string]string{
			"X-Original-URL": "/blocked/item",
		})
		if rec.Code != http.StatusForbidden || rec.Header().Get("X-Gate-Decision") != decisionBlocked {
			t.Errorf("decision block status=%d header=%q", rec.Code, rec.Header().Get("X-Gate-Decision"))
		}

		// Non-HTML API request is allowed without a cookie.
		rec = serve(env.handler, http.MethodGet, "http://app.example.com/__gate/decision", "", map[string]string{
			"Accept":         "application/json",
			"X-Original-URL": "/api/items",
		})
		if rec.Code != http.StatusNoContent || rec.Header().Get("X-Gate-Decision") != decisionAllowed {
			t.Errorf("decision api status=%d header=%q", rec.Code, rec.Header().Get("X-Gate-Decision"))
		}

		rec = serve(env.handler, http.MethodPut, "http://app.example.com/__gate/decision", "", nil)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("decision PUT status = %d, want 405", rec.Code)
		}
	})

	t.Run("wall route serves safe-next wall", func(t *testing.T) {
		rec := serve(env.handler, http.MethodGet, "http://app.example.com/__gate/wall?next=/page%3Fx%3D1", "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("wall route status = %d", rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, `data-next="/page?x=1"`) || !strings.Contains(body, "Verity.render") {
			t.Errorf("wall route missing next/wall: %s", body[:min(len(body), 200)])
		}
		rec = serve(env.handler, http.MethodGet, "http://app.example.com/__gate/wall?next=//evil.example/x", "", nil)
		if strings.Contains(rec.Body.String(), "evil.example") {
			t.Error("unsafe next URL was rendered into wall")
		}
	})
}

func TestWallModeSignedHeaders(t *testing.T) {
	env := newTestGate(t, nil)
	// Unauthenticated non-HTML request is allowed with a signed header.
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/api/items", "", map[string]string{
		"Accept":              "application/json",
		"X-Verity-Gate":       "verified",
		"X-Verity-Gate-Sig":   "forged",
		"X-Verity-Gate-Spoof": "1",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	last := env.upstream.Requests()[len(env.upstream.Requests())-1]
	if last.Header.Get("X-Verity-Gate") != decisionAllowed {
		t.Errorf("X-Verity-Gate = %q, want allowed", last.Header.Get("X-Verity-Gate"))
	}
	if last.Header.Get("X-Verity-Gate-Sig") != signDecision(env.cfg.CookieSecret, "GET", "/api/items", decisionAllowed) {
		t.Error("wall mode allowed signature mismatch")
	}
	if last.Header.Get("X-Verity-Gate-Spoof") != "" {
		t.Error("spoofed gate header leaked in wall mode")
	}
	// Valid cookie request gets verified.
	cookie := signSession(env.cfg.CookieSecret, time.Now().Add(time.Minute).Unix())
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
		"Accept": "text/html",
		"Cookie": cookieName + "=" + cookie,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	last = env.upstream.Requests()[len(env.upstream.Requests())-1]
	if last.Header.Get("X-Verity-Gate") != decisionVerified ||
		last.Header.Get("X-Verity-Gate-Sig") != signDecision(env.cfg.CookieSecret, "GET", "/page", decisionVerified) {
		t.Errorf("verified header/sig wrong: %v", last.Header)
	}
}

func TestFirewallLogPolicyAndBlockedHits(t *testing.T) {
	fwPath := filepath.Join(t.TempDir(), "fw.jsonl")
	policyPath := writePolicyFile(t, `
rules:
  - user_agent_contains: BadBot
    path_prefix: /firewall
    action: block
  - path_prefix: /maze
    action: maze
`)
	env := newTestGate(t, func(c *config) {
		c.PolicyFile = policyPath
		c.Maze = true
		c.FirewallLog = fwPath
		c.AllowedHosts = []string{"app.example.com"}
	})
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/firewall/x", "", map[string]string{
		"Accept":     "text/html",
		"User-Agent": "BadBot/1",
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("block status = %d", rec.Code)
	}
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/maze/x", "", map[string]string{"Accept": "text/html"})
	if rec.Code != http.StatusOK {
		t.Fatalf("maze status = %d", rec.Code)
	}
	// Host mismatch is also logged.
	rec = serve(env.handler, http.MethodGet, "http://evil.example/x", "", nil)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("host mismatch status = %d", rec.Code)
	}
	raw, err := os.ReadFile(fwPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("firewall lines = %d, want 3: %s", len(lines), raw)
	}
	wants := []string{"policy_block", "policy_maze", "host_mismatch"}
	for i, want := range wants {
		var entry firewallEntry
		if err := json.Unmarshal([]byte(lines[i]), &entry); err != nil {
			t.Fatalf("line %d JSON: %v", i, err)
		}
		if entry.Reason != want || entry.IP != "192.0.2.1" {
			t.Errorf("line %d = %+v, want reason %q ip 192.0.2.1", i, entry, want)
		}
		if _, err := time.Parse(time.RFC3339, entry.Time); err != nil {
			t.Errorf("line %d time %q: %v", i, entry.Time, err)
		}
	}
}

func TestAIRobotsFileLiveReload(t *testing.T) {
	robotsPath := filepath.Join(t.TempDir(), "ai.robots.txt")
	content := `# generated ai.robots.txt
User-agent: GPTBot
User-agent: CCBot
Disallow: /

User-agent: AllowedAI
Allow: /
`
	if err := os.WriteFile(robotsPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	env := newTestGate(t, func(c *config) {
		c.Maze = true
		c.AIRobotsFile = robotsPath
	})

	// Disallow: non-page request gets maze.
	rec := serve(env.handler, http.MethodGet, "http://app.example.com/api/data", "", map[string]string{
		"Accept":     "application/json",
		"User-Agent": "GPTBot/1.0",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<a href=") {
		t.Fatalf("GPTBot disallow status=%d, want maze", rec.Code)
	}
	if env.upstream.Count() != 0 {
		t.Error("disallowed bot reached upstream")
	}

	// Allow entry bypasses the wall.
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
		"Accept":     "text/html",
		"User-Agent": "AllowedAI/2.0",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream GET /page") {
		t.Fatalf("AllowedAI not allowed: %d", rec.Code)
	}

	// Change the file (mtime + size) and verify it is reloaded on the next request.
	newContent := `# reloaded
User-agent: GPTBot
Allow: /
`
	if err := os.WriteFile(robotsPath, []byte(newContent), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(robotsPath, future, future); err != nil {
		t.Fatal(err)
	}
	rec = serve(env.handler, http.MethodGet, "http://app.example.com/page", "", map[string]string{
		"Accept":     "text/html",
		"User-Agent": "GPTBot/1.0",
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "upstream GET /page") {
		t.Fatalf("reloaded allow entry did not bypass: %d %q", rec.Code, rec.Body.String())
	}
}

func TestPolicyCountryCIDRAndHeaderMatches(t *testing.T) {
	policyPath := writePolicyFile(t, `
rules:
  - match:
      country: BR
      cidr: 10.0.0.0/8
      header:
        X-Api-Key: secret
      method: POST
      path_prefix: /admin
    action: block
`)
	env := newTestGate(t, func(c *config) {
		c.PolicyFile = policyPath
		c.TrustedProxy = true
	})
	req := httptest.NewRequest(http.MethodPost, "http://app.example.com/admin/x", nil)
	req.RemoteAddr = "10.1.2.3:1234"
	req.Header.Set("CF-IPCountry", "BR")
	req.Header.Set("X-Api-Key", "secret")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Forwarded-For", "10.1.2.3")
	rec := httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("matched policy status = %d, want 403", rec.Code)
	}
	if env.upstream.Count() != 0 {
		t.Error("blocked policy request reached upstream")
	}

	// Missing country fails the match and falls through to normal wall behavior.
	req = httptest.NewRequest(http.MethodPost, "http://app.example.com/admin/x", nil)
	req.RemoteAddr = "10.1.2.3:1234"
	req.Header.Set("X-Api-Key", "secret")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Forwarded-For", "10.1.2.3")
	rec = httptest.NewRecorder()
	env.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unmatched policy status = %d, want proxy 200", rec.Code)
	}
}

func TestRobotsParser(t *testing.T) {
	agents := parseRobots(`
# comment
User-agent: GPTBot
User-agent: CCBot
Disallow: /

User-agent: AllowedBot
Allow: /
Disallow: /private
`)
	if allowed, ok := agents["gptbot"]; !ok || allowed {
		t.Errorf("gptbot = %v,%v", allowed, ok)
	}
	if allowed, ok := agents["ccbot"]; !ok || allowed {
		t.Errorf("ccbot = %v,%v", allowed, ok)
	}
	if allowed, ok := agents["allowedbot"]; !ok || allowed {
		t.Errorf("allowedbot should be disallowed because disallow wins: %v,%v", allowed, ok)
	}
	agents = parseRobots("User-agent: GoodAI\nAllow: /\n")
	if allowed, ok := agents["goodai"]; !ok || !allowed {
		t.Errorf("goodai = %v,%v", allowed, ok)
	}
}

func TestWebSocketUpgradePassesThroughDecisionAndWall(t *testing.T) {
	for _, mode := range []string{"wall", "decision"} {
		t.Run(mode, func(t *testing.T) {
			env := newTestGate(t, func(c *config) { c.Mode = mode })
			rec := serve(env.handler, http.MethodGet, "http://app.example.com/socket", "", map[string]string{
				"Accept":     "*/*",
				"Connection": "Upgrade",
				"Upgrade":    "websocket",
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d", rec.Code)
			}
			reqs := env.upstream.Requests()
			if len(reqs) != 1 {
				t.Fatalf("upstream count = %d", len(reqs))
			}
			if reqs[0].Header.Get("Upgrade") != "websocket" || reqs[0].Header.Get("Connection") == "" {
				t.Errorf("upgrade headers not forwarded: %v", reqs[0].Header)
			}
			if strings.Contains(rec.Body.String(), "Verity.render") {
				t.Error("upgrade request got wall")
			}
		})
	}
}
