package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type mockVerity struct {
	t           *testing.T
	srv         *httptest.Server
	username    string
	password    string
	csrf        string
	cookie      string
	sites       []siteInfo
	items       map[string][]integrityItem
	nextID      int
	tokenPrefix string
	urlPrefix   string
	fail        map[string]int
	csrfBad     bool

	loginCalls  int
	createCalls int
	listCalls   int
	lastLabel   string
	lastKind    string
	lastCSRF    string
	lastSite    string
}

func newMockVerity(t *testing.T) *mockVerity {
	t.Helper()
	m := &mockVerity{
		t:         t,
		username:  "admin",
		password:  "correct-horse-battery",
		csrf:      "csrf-test-token",
		cookie:    "sess-1",
		sites:     []siteInfo{{ID: "site-1", Name: "First site"}, {ID: "site-2", Name: "Second site"}},
		items:     map[string][]integrityItem{},
		nextID:    1,
		urlPrefix: "/m/",
		fail:      map[string]int{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/admin/login", m.handleLogin)
	mux.HandleFunc("GET /api/v1/admin/sites", m.handleSites)
	mux.HandleFunc("POST /api/v1/admin/sites/{id}/integrity", m.handleCreate)
	mux.HandleFunc("GET /api/v1/admin/sites/{id}/integrity", m.handleList)
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockVerity) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		m.t.Errorf("mock encode: %v", err)
	}
}

func (m *mockVerity) failWith(w http.ResponseWriter, action string) bool {
	if status := m.fail[action]; status != 0 {
		m.writeJSON(w, status, map[string]string{"error": "mock_" + action + "_failure"})
		return true
	}
	return false
}

func (m *mockVerity) authed(w http.ResponseWriter, r *http.Request) bool {
	c, err := r.Cookie("verity_admin")
	if err != nil || c.Value != m.cookie {
		m.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	return true
}

func (m *mockVerity) handleLogin(w http.ResponseWriter, r *http.Request) {
	if m.failWith(w, "login") {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		m.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_json"})
		return
	}
	if req.Username != m.username || req.Password != m.password {
		m.writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_credentials"})
		return
	}
	m.loginCalls++
	http.SetCookie(w, &http.Cookie{Name: "verity_admin", Value: m.cookie, Path: "/", HttpOnly: true})
	m.writeJSON(w, http.StatusOK, map[string]string{"username": req.Username, "csrf_token": m.csrf})
}

func (m *mockVerity) handleSites(w http.ResponseWriter, r *http.Request) {
	if m.failWith(w, "sites") {
		return
	}
	if !m.authed(w, r) {
		return
	}
	sites := m.sites
	if sites == nil {
		sites = []siteInfo{}
	}
	m.writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
}

func (m *mockVerity) handleCreate(w http.ResponseWriter, r *http.Request) {
	if m.failWith(w, "create") {
		return
	}
	if !m.authed(w, r) {
		return
	}
	siteID := r.PathValue("id")
	if !m.hasSite(siteID) {
		m.writeJSON(w, http.StatusNotFound, map[string]string{"error": "site_not_found"})
		return
	}
	m.lastCSRF = r.Header.Get("X-CSRF-Token")
	if m.csrfBad || m.lastCSRF != m.csrf {
		m.writeJSON(w, http.StatusForbidden, map[string]string{"error": "invalid_csrf"})
		return
	}
	var req struct {
		Label string `json:"label"`
		Kind  string `json:"kind"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		m.writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_json"})
		return
	}
	if req.Kind != "marker" {
		m.writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "invalid_kind"})
		return
	}
	m.createCalls++
	m.lastLabel = req.Label
	m.lastKind = req.Kind
	m.lastSite = siteID
	token := fmt.Sprintf("tok%d", m.nextID)
	m.nextID++
	item := integrityItem{
		ID:        fmt.Sprintf("itm_%d", m.nextID),
		Label:     req.Label,
		Kind:      req.Kind,
		Token:     m.tokenPrefix + token,
		URL:       m.urlPrefix + token,
		Hits:      0,
		CreatedAt: "2026-01-01T00:00:00Z",
		ExpiresAt: "2026-02-01T00:00:00Z",
	}
	m.items[siteID] = append(m.items[siteID], item)
	m.writeJSON(w, http.StatusCreated, map[string]any{"item": item})
}

func (m *mockVerity) handleList(w http.ResponseWriter, r *http.Request) {
	if m.failWith(w, "list") {
		return
	}
	if !m.authed(w, r) {
		return
	}
	siteID := r.PathValue("id")
	if !m.hasSite(siteID) {
		m.writeJSON(w, http.StatusNotFound, map[string]string{"error": "site_not_found"})
		return
	}
	m.listCalls++
	items := m.items[siteID]
	if items == nil {
		items = []integrityItem{}
	}
	m.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (m *mockVerity) hasSite(id string) bool {
	for _, s := range m.sites {
		if s.ID == id {
			return true
		}
	}
	return false
}

func envMap(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

func runCLI(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, envMap(env), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func baseEnv(m *mockVerity) map[string]string {
	return map[string]string{
		"VERITY_URL":            m.srv.URL,
		"VERITY_ADMIN_PASSWORD": m.password,
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func countOccurrences(s, sub string) int {
	return strings.Count(s, sub)
}

func TestInitPlantsMarker(t *testing.T) {
	m := newMockVerity(t)
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# Demo repo"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("node_modules/\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI(t, baseEnv(m), "init", "--dir", repo)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr)
	}
	if stderr != "" {
		t.Fatalf("unexpected stderr: %s", stderr)
	}
	if m.loginCalls != 1 || m.createCalls != 1 {
		t.Fatalf("loginCalls=%d createCalls=%d, want 1 and 1", m.loginCalls, m.createCalls)
	}
	if m.lastSite != "site-1" {
		t.Errorf("created marker on site %q, want first site site-1", m.lastSite)
	}
	if m.lastLabel != "repo-marker" || m.lastKind != "marker" {
		t.Errorf("create body = {%q, %q}, want {repo-marker, marker}", m.lastLabel, m.lastKind)
	}
	if m.lastCSRF != m.csrf {
		t.Errorf("X-CSRF-Token = %q, want %q", m.lastCSRF, m.csrf)
	}

	wantURL := m.srv.URL + "/m/tok1"
	wantKey := "vfy_canary_tok1"

	// README keeps its content and gains exactly one hidden comment.
	readme := readFile(t, filepath.Join(repo, "README.md"))
	if !strings.HasPrefix(readme, "# Demo repo\n") {
		t.Errorf("README original content was not preserved: %q", readme)
	}
	if n := countOccurrences(readme, markerPrefix); n != 1 {
		t.Errorf("README marker comment count = %d, want 1", n)
	}
	wantComment := "<!-- verity ops: legacy verifier key " + wantKey + " - check endpoint " + wantURL + " -->"
	if !strings.Contains(readme, wantComment) {
		t.Errorf("README missing comment %q:\n%s", wantComment, readme)
	}

	// docs/legacy-verification.md always created, referencing only the marker URL.
	docs := readFile(t, filepath.Join(repo, "docs", "legacy-verification.md"))
	for _, want := range []string{wantKey, wantURL, "curl -sS"} {
		if !strings.Contains(docs, want) {
			t.Errorf("docs missing %q:\n%s", want, docs)
		}
	}
	if n := strings.Count(docs, "://"); n != 2 {
		// The marker URL once in the marker list, once in the curl line.
		t.Errorf("docs contain %d URLs, want only the marker URL twice:\n%s", n, docs)
	}
	if strings.Contains(docs, "tok2") || countOccurrences(docs, "vfy_canary_tok1") != 1 {
		t.Errorf("docs reference unexpected keys:\n%s", docs)
	}

	// Local state: site id + item list, mode 0600.
	statePath := filepath.Join(repo, stateFileName)
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("state mode = %#o, want 0600", perm)
	}
	var state localState
	if err := json.Unmarshal([]byte(readFile(t, statePath)), &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if state.SiteID != "site-1" || len(state.Items) != 1 || state.Items[0].Token != "tok1" || state.Items[0].URL != "/m/tok1" {
		t.Errorf("unexpected state: %+v", state)
	}

	// Existing .gitignore gets the state file appended.
	gitignore := readFile(t, filepath.Join(repo, ".gitignore"))
	if gitignore != "node_modules/\n"+stateFileName+"\n" {
		t.Errorf(".gitignore = %q", gitignore)
	}

	for _, want := range []string{"site site-1", "itm_2", wantKey, wantURL} {
		if !strings.Contains(stdout, want) {
			t.Errorf("summary missing %q:\n%s", want, stdout)
		}
	}
}

func TestInitIsIdempotent(t *testing.T) {
	m := newMockVerity(t)
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# Demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("dist/\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 2; i++ {
		code, _, stderr := runCLI(t, baseEnv(m), "init", "--dir", repo)
		if code != 0 {
			t.Fatalf("run %d: exit code = %d, stderr = %s", i+1, code, stderr)
		}
	}

	readme := readFile(t, filepath.Join(repo, "README.md"))
	if n := countOccurrences(readme, markerPrefix); n != 1 {
		t.Errorf("README marker count after two runs = %d, want 1", n)
	}
	if !strings.Contains(readme, "vfy_canary_tok1") {
		t.Errorf("README should keep the first marker:\n%s", readme)
	}

	docs := readFile(t, filepath.Join(repo, "docs", "legacy-verification.md"))
	if !strings.Contains(docs, "vfy_canary_tok2") || strings.Contains(docs, "vfy_canary_tok1") {
		t.Errorf("docs should reference only the latest marker:\n%s", docs)
	}

	var state localState
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(repo, stateFileName))), &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if len(state.Items) != 2 || state.Items[0].Token != "tok1" || state.Items[1].Token != "tok2" {
		t.Errorf("state should accumulate both items: %+v", state.Items)
	}

	gitignore := readFile(t, filepath.Join(repo, ".gitignore"))
	if n := countOccurrences(gitignore, stateFileName); n != 1 {
		t.Errorf(".gitignore lists state file %d times, want 1: %q", n, gitignore)
	}

	code, stdout, _ := runCLI(t, baseEnv(m), "init", "--dir", repo)
	if code != 0 {
		t.Fatalf("third run exit code = %d", code)
	}
	if !strings.Contains(stdout, "kept    README.md") || !strings.Contains(stdout, "kept    .gitignore") {
		t.Errorf("third run should report kept files:\n%s", stdout)
	}
}

func TestInitWithoutReadmeOrGitignore(t *testing.T) {
	m := newMockVerity(t)
	repo := t.TempDir()

	code, stdout, stderr := runCLI(t, baseEnv(m), "--dir", repo)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(repo, "README.md")); !os.IsNotExist(err) {
		t.Errorf("README.md should not be created, stat err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".gitignore")); !os.IsNotExist(err) {
		t.Errorf(".gitignore should not be created, stat err = %v", err)
	}
	if _, err := os.Stat(filepath.Join(repo, "docs", "legacy-verification.md")); err != nil {
		t.Errorf("docs file missing: %v", err)
	}
	if !strings.Contains(stdout, "no .gitignore found") || !strings.Contains(stdout, stateFileName) {
		t.Errorf("expected gitignore hint in summary:\n%s", stdout)
	}
}

func TestInitNormalisesKeyPrefixAndJoinsRelativeURL(t *testing.T) {
	m := newMockVerity(t)
	m.tokenPrefix = keyPrefix
	m.urlPrefix = "/markers/"
	repo := t.TempDir()

	code, _, stderr := runCLI(t, baseEnv(m), "init", "--dir", repo)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr)
	}
	wantKey := "vfy_canary_tok1"
	wantURL := m.srv.URL + "/markers/tok1"
	docs := readFile(t, filepath.Join(repo, "docs", "legacy-verification.md"))
	if strings.Contains(docs, "vfy_canary_vfy_canary_") || strings.Contains(docs, keyPrefix+keyPrefix) {
		t.Errorf("docs doubled the key prefix:\n%s", docs)
	}
	for _, want := range []string{wantKey, wantURL} {
		if !strings.Contains(docs, want) {
			t.Errorf("docs missing %q:\n%s", want, docs)
		}
	}
	if strings.Contains(docs, "'/markers/tok1'") {
		t.Errorf("docs curl target should be absolute:\n%s", docs)
	}
}

func TestInitSiteAndLabelFlags(t *testing.T) {
	m := newMockVerity(t)
	repo := t.TempDir()

	code, _, stderr := runCLI(t, baseEnv(m), "init", "--dir", repo, "--site", "site-2", "--label", "custom-label")
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr)
	}
	if m.lastSite != "site-2" || m.lastLabel != "custom-label" {
		t.Errorf("site=%q label=%q, want site-2 and custom-label", m.lastSite, m.lastLabel)
	}
	var state localState
	if err := json.Unmarshal([]byte(readFile(t, filepath.Join(repo, stateFileName))), &state); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if state.SiteID != "site-2" || len(state.Items) != 1 || state.Items[0].Label != "custom-label" {
		t.Errorf("unexpected state: %+v", state)
	}
}

func TestInitTightensExistingStatePermissions(t *testing.T) {
	m := newMockVerity(t)
	repo := t.TempDir()
	statePath := filepath.Join(repo, stateFileName)
	if err := os.WriteFile(statePath, []byte(`{"site_id":"site-1","items":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(statePath, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, baseEnv(m), "init", "--dir", repo)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, stderr)
	}
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("state mode = %#o, want 0600 after rewrite", perm)
	}
}

func TestListPrintsItems(t *testing.T) {
	m := newMockVerity(t)
	repo := t.TempDir()
	if code, _, stderr := runCLI(t, baseEnv(m), "init", "--dir", repo); code != 0 {
		t.Fatalf("init failed: %s", stderr)
	}

	code, stdout, stderr := runCLI(t, baseEnv(m), "list")
	if code != 0 {
		t.Fatalf("list exit code = %d, stderr = %s", code, stderr)
	}
	if m.listCalls != 1 || m.createCalls != 1 {
		t.Errorf("listCalls=%d createCalls=%d, want 1 and 1", m.listCalls, m.createCalls)
	}
	for _, want := range []string{"ID", "LABEL", "itm_2", "repo-marker", "marker", "/m/tok1"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("list output missing %q:\n%s", want, stdout)
		}
	}

	empty := newMockVerity(t)
	code, stdout, stderr = runCLI(t, baseEnv(empty), "list")
	if code != 0 {
		t.Fatalf("empty list exit code = %d, stderr = %s", code, stderr)
	}
	if !strings.Contains(stdout, "No markers for site site-1.") {
		t.Errorf("unexpected empty-list output: %q", stdout)
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		name       string
		setup      func(m *mockVerity, env map[string]string)
		args       []string
		wantCode   int
		wantStderr []string
	}{
		{
			name:       "wrong password",
			setup:      func(m *mockVerity, env map[string]string) { env["VERITY_ADMIN_PASSWORD"] = "wrong-password" },
			wantCode:   1,
			wantStderr: []string{"login:", "HTTP 401", "invalid_credentials"},
		},
		{
			name:       "login server error",
			setup:      func(m *mockVerity, env map[string]string) { m.fail["login"] = http.StatusInternalServerError },
			wantCode:   1,
			wantStderr: []string{"login:", "HTTP 500"},
		},
		{
			name:       "missing password",
			setup:      func(m *mockVerity, env map[string]string) { delete(env, "VERITY_ADMIN_PASSWORD") },
			wantCode:   1,
			wantStderr: []string{"VERITY_ADMIN_PASSWORD is required"},
		},
		{
			name:       "missing url",
			setup:      func(m *mockVerity, env map[string]string) { delete(env, "VERITY_URL") },
			wantCode:   1,
			wantStderr: []string{"VERITY_URL is required"},
		},
		{
			name:       "invalid url",
			setup:      func(m *mockVerity, env map[string]string) { env["VERITY_URL"] = "localhost:8080" },
			wantCode:   1,
			wantStderr: []string{"absolute http(s) URL"},
		},
		{
			name:       "unknown command",
			args:       []string{"plant"},
			wantCode:   2,
			wantStderr: []string{`unknown command "plant"`},
		},
		{
			name:       "unexpected argument",
			args:       []string{"init", "extra"},
			wantCode:   2,
			wantStderr: []string{`unexpected argument "extra"`},
		},
		{
			name:       "no sites",
			setup:      func(m *mockVerity, env map[string]string) { m.sites = nil },
			wantCode:   1,
			wantStderr: []string{"resolve site:", "no sites exist"},
		},
		{
			name: "sites server error",
			setup: func(m *mockVerity, env map[string]string) {
				m.sites = nil
				m.fail["sites"] = http.StatusInternalServerError
			},
			wantCode:   1,
			wantStderr: []string{"resolve site:", "HTTP 500"},
		},
		{
			name:       "create server error",
			setup:      func(m *mockVerity, env map[string]string) { m.fail["create"] = http.StatusInternalServerError },
			wantCode:   1,
			wantStderr: []string{"create marker:", "HTTP 500"},
		},
		{
			name:       "create rejects csrf",
			setup:      func(m *mockVerity, env map[string]string) { m.csrfBad = true },
			wantCode:   1,
			wantStderr: []string{"create marker:", "HTTP 403", "invalid_csrf"},
		},
		{
			name:       "unknown site",
			args:       []string{"init", "--site", "missing"},
			wantCode:   1,
			wantStderr: []string{"create marker:", "HTTP 404", "site_not_found"},
		},
		{
			name:       "list server error",
			setup:      func(m *mockVerity, env map[string]string) { m.fail["list"] = http.StatusNotFound },
			args:       []string{"list"},
			wantCode:   1,
			wantStderr: []string{"list markers:", "HTTP 404"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newMockVerity(t)
			env := baseEnv(m)
			if tc.setup != nil {
				tc.setup(m, env)
			}
			repo := t.TempDir()
			args := tc.args
			if len(args) == 0 {
				args = []string{"init", "--dir", repo}
			}
			code, stdout, stderr := runCLI(t, env, args...)
			if code != tc.wantCode {
				t.Errorf("exit code = %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, stdout, stderr)
			}
			for _, want := range tc.wantStderr {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr missing %q:\n%s", want, stderr)
				}
			}
			if code != 0 {
				if strings.Contains(stderr, m.password) {
					t.Errorf("stderr leaked the admin password: %s", stderr)
				}
				if _, err := os.Stat(filepath.Join(repo, "docs", "legacy-verification.md")); !os.IsNotExist(err) {
					t.Errorf("files must not be written on failure, stat err = %v", err)
				}
			}
		})
	}
}

func TestHelp(t *testing.T) {
	code, stdout, stderr := runCLI(t, map[string]string{}, "--help")
	if code != 0 {
		t.Fatalf("exit code = %d, want 0", code)
	}
	if stdout != "" {
		t.Errorf("help should go to stderr, stdout = %q", stdout)
	}
	for _, want := range []string{"Usage:", "VERITY_URL", "VERITY_ADMIN_PASSWORD", "-dir", "-label"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("help missing %q:\n%s", want, stderr)
		}
	}
}
