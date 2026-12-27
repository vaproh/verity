package public

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/engine"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/providers"
	"github.com/vaproh/verity/internal/storage/sqlite"
	"github.com/vaproh/verity/internal/token"
)

type formTestSetup struct {
	h          *Handler
	store      *sqlite.Store
	eng        *engine.Engine
	site       *domain.Site
	key        *domain.SiteKey
	destURL    string
	destSec    string
	origin     string
	remoteIP   string
	formClient *http.Client
}

func newFormTestSetup(t *testing.T) *formTestSetup {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Default()
	cfg.Env = "development"
	cfg.BaseURL = "http://example.test"
	cfg.DataDir = dir
	cfg.Database.Path = filepath.Join(dir, "verity.db")
	cfg.Assets.Dir = filepath.Join(dir, "assets")
	cfg.Admin.Username = "admin"
	cfg.Admin.Password = "test-password-123"
	store, err := sqlite.Open(cfg.Database.Path, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := engine.New(context.Background(), &cfg, store, providers.NewRegistry(), nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	ctx := context.Background()
	now := time.Now().UTC()
	kp, err := token.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	siteCfg := domain.DefaultSiteConfig()
	siteCfg.Origins = []string{"https://app.example.com"}
	site := &domain.Site{ID: token.NewID(token.PrefixSite, 12), Name: "form-test", CreatedAt: now, UpdatedAt: now}
	key := &domain.SiteKey{ID: kp.KeyID, SiteID: site.ID, PublicKey: kp.PublicKey, SecretHash: kp.SecretHash, CreatedAt: now}
	if err := store.CreateSite(ctx, site, &siteCfg, key); err != nil {
		t.Fatal(err)
	}
	destURL := "https://hooks.example.com/form"
	destSec := "forward-secret-123456"
	if err := store.SetFormDestination(ctx, &domain.FormDestination{
		SiteID: site.ID, DestURL: destURL, Allowlist: []string{"hooks.example.com"},
		ForwardSecret: destSec, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	h := &Handler{Cfg: &cfg, Store: store, Engine: eng, IP: middleware.NewClientIP(nil), Log: log}
	return &formTestSetup{h: h, store: store, eng: eng, site: site, key: key, destURL: destURL, destSec: destSec, origin: "https://app.example.com", remoteIP: "203.0.113.7"}
}

func (s *formTestSetup) createToken(t *testing.T, action string, expires time.Time) string {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	plain, hash, err := token.NewVerificationToken()
	if err != nil {
		t.Fatal(err)
	}
	sess := &domain.Session{
		ID: token.NewID(token.PrefixSession, token.IDBytes), SiteID: s.site.ID,
		TokenHash: token.Hash(token.NewID("ses", 12)), CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	ch := &domain.Challenge{
		ID: token.NewID("chl", 12), SiteID: s.site.ID, SessionID: sess.ID, Provider: domain.ProviderPassive,
		State: domain.StateCreated, Action: action, Hostname: "app.example.com",
		Payload: json.RawMessage(`{}`), PublicPayload: json.RawMessage(`{}`),
		MaxAttempts: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), UpdatedAt: now,
	}
	if err := s.store.CreateChallenge(ctx, ch); err != nil {
		t.Fatal(err)
	}
	tok := &domain.VerificationToken{
		ID: token.NewID("tok", 12), TokenHash: hash, SiteID: s.site.ID, ChallengeID: ch.ID,
		SessionID: sess.ID, Action: action, Hostname: "app.example.com", CreatedAt: now,
		ExpiresAt: expires, Provider: domain.ProviderPassive,
	}
	if err := s.store.CompletePassiveChallenge(ctx, ch, tok, now); err != nil {
		t.Fatal(err)
	}
	return plain
}

func (s *formTestSetup) submit(t *testing.T, body string, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/form/"+s.key.PublicKey, strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Origin", s.origin)
	req.RemoteAddr = s.remoteIP + ":44444"
	req.SetPathValue("key", s.key.PublicKey)
	rec := httptest.NewRecorder()
	s.h.FormSubmit(rec, req)
	return rec
}

func TestFormProxyForwardSignatureReplayAndMultipart(t *testing.T) {
	setup := newFormTestSetup(t)
	var mu sync.Mutex
	var gotFields url.Values
	var gotSig string
	var hits int
	dest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		forwarded, _ := url.ParseQuery(string(raw))
		mu.Lock()
		gotFields = forwarded
		gotSig = r.Header.Get("X-Verity-Forward-Sig")
		hits++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("received"))
	}))
	defer dest.Close()

	// Test-only client redirects every destination hostname to the local TLS
	// receiver, so the production URL/SSRF validation stays intact.
	tr := dest.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // test-only receiver
	addr := dest.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	setup.h.formHTTP = &http.Client{Transport: tr, Timeout: 5 * time.Second}

	tok := setup.createToken(t, "form", time.Now().UTC().Add(5*time.Minute))
	body := url.Values{"name": {"alice"}, "email": {"a@example.com"}, "verity_token": {tok}, "verity_action": {"form"}}.Encode()
	rec := setup.submit(t, body, "application/x-www-form-urlencoded")
	if rec.Code != http.StatusAccepted || rec.Body.String() != "received" {
		t.Fatalf("forward failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	fieldsCopy, sigCopy := gotFields, gotSig
	mu.Unlock()
	if fieldsCopy.Get("name") != "alice" || fieldsCopy.Get("verity_token") != "" || fieldsCopy.Get("verity_action") != "" {
		t.Fatalf("forwarded fields not sanitised: %v", fieldsCopy)
	}
	var ts, v1 string
	for _, part := range strings.Split(sigCopy, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		if k == "t" {
			ts = v
		} else if k == "v1" {
			v1 = v
		}
	}
	if ts == "" || v1 == "" {
		t.Fatalf("missing forward signature: %q", sigCopy)
	}
	if want := pq.MAC([]byte(setup.destSec), ts+"."+fieldsCopy.Encode()); want != v1 {
		t.Fatalf("forward signature mismatch: got %s want %s", v1, want)
	}

	// Replay of the same token is rejected.
	rec = setup.submit(t, body, "application/x-www-form-urlencoded")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "token_used") {
		t.Fatalf("expected token_used on replay, got %d %s", rec.Code, rec.Body.String())
	}

	// Action mismatch is rejected (token still consumed atomically).
	tok2 := setup.createToken(t, "login", time.Now().UTC().Add(5*time.Minute))
	rec = setup.submit(t, url.Values{"name": {"x"}, "verity_token": {tok2}, "verity_action": {"form"}}.Encode(), "application/x-www-form-urlencoded")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "action_mismatch") {
		t.Fatalf("expected action_mismatch, got %d %s", rec.Code, rec.Body.String())
	}

	// Multipart input is accepted and forwarded as urlencoded fields.
	tok3 := setup.createToken(t, "form", time.Now().UTC().Add(5*time.Minute))
	var buf strings.Builder
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("name", "bob")
	_ = mw.WriteField("verity_token", tok3)
	_ = mw.WriteField("verity_action", "form")
	_ = mw.Close()
	mu.Lock()
	hits = 0
	mu.Unlock()
	rec = setup.submit(t, buf.String(), mw.FormDataContentType())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("multipart forward failed: %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if gotFields.Get("name") != "bob" || hits != 1 {
		t.Fatalf("multipart fields wrong: %v hits=%d", gotFields, hits)
	}
	mu.Unlock()
}

func TestFormProxyRateLimitAndMissingDestination(t *testing.T) {
	setup := newFormTestSetup(t)
	// Deterministic tiny bucket: 2 requests burst, negligible refill.
	setup.h.formRL = newTokenBucket(0.0001, 2)
	setup.h.formHTTP = &http.Client{Timeout: time.Second}
	body := "name=x"
	for i := 0; i < 2; i++ {
		rec := setup.submit(t, body, "application/x-www-form-urlencoded")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("request %d expected 400 missing_token, got %d %s", i, rec.Code, rec.Body.String())
		}
	}
	rec := setup.submit(t, body, "application/x-www-form-urlencoded")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit, got %d %s", rec.Code, rec.Body.String())
	}
	// Multipart body cap also returns 413.
	setup.h.formRL = newTokenBucket(1, 10)
	var bigBuf strings.Builder
	bigWriter := multipart.NewWriter(&bigBuf)
	_ = bigWriter.WriteField("blob", strings.Repeat("a", 70<<10))
	_ = bigWriter.Close()
	rec = setup.submit(t, bigBuf.String(), bigWriter.FormDataContentType())
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized multipart, got %d %s", rec.Code, rec.Body.String())
	}

	// Unconfigured destination returns 404 (fresh handler with fresh bucket).
	if _, err := setup.store.DeleteFormDestination(context.Background(), setup.site.ID); err != nil {
		t.Fatal(err)
	}
	setup.h.formRL = newTokenBucket(1, 10)
	rec = setup.submit(t, body, "application/x-www-form-urlencoded")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "form_proxy_not_configured") {
		t.Fatalf("expected form_proxy_not_configured, got %d %s", rec.Code, rec.Body.String())
	}
}

func TestValidatePublicHTTPSURLAndSafeClientSSRF(t *testing.T) {
	bad := []string{
		"", "http://example.com/x", "https://127.0.0.1/x", "https://10.0.0.1/x",
		"https://192.168.1.1/x", "https://169.254.169.254/latest", "https://[::1]/x",
		"https://localhost/x", "https://foo.localhost/x", "https://user:pass@example.com/x",
		"https://100.64.0.1/x", "https://0.0.0.0/x",
	}
	for _, raw := range bad {
		if _, err := middleware.ValidatePublicHTTPSURL(raw); err == nil {
			t.Fatalf("ValidatePublicHTTPSURL(%q) should fail", raw)
		}
	}
	if _, err := middleware.ValidatePublicHTTPSURL("https://hooks.example.com/form"); err != nil {
		t.Fatalf("valid public https URL rejected: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	client := middleware.NewSafeHTTPClient()
	if resp, err := client.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Fatal("safe client must block loopback dial")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/next", nil)
	if err := client.CheckRedirect(req, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("safe client must not follow redirects: %v", err)
	}
}
