package verity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestNewClientValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{"missing secret", Config{ServerURL: "https://captcha.example.com"}, true},
		{"missing url", Config{SecretKey: "vsk_abc"}, true},
		{"relative url", Config{SecretKey: "vsk_abc", ServerURL: "/api"}, true},
		{"ftp url", Config{SecretKey: "vsk_abc", ServerURL: "ftp://captcha.example.com"}, true},
		{"no host", Config{SecretKey: "vsk_abc", ServerURL: "https://"}, true},
		{"valid", Config{SecretKey: "vsk_abc", ServerURL: "https://captcha.example.com/"}, false},
		{"valid http localhost", Config{SecretKey: "vsk_abc", ServerURL: "http://127.0.0.1:8080"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient(tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				var verr *Error
				if !errors.As(err, &verr) || verr.Code != CodeInvalidConfig {
					t.Fatalf("expected invalid_config *Error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.timeout != defaultTimeout {
				t.Fatalf("default timeout = %v, want %v", c.timeout, defaultTimeout)
			}
			if c.serverURL != "https://captcha.example.com" && tc.name == "valid" {
				t.Fatalf("server URL not trimmed: %q", c.serverURL)
			}
		})
	}
}

func TestNewClientCustomTimeout(t *testing.T) {
	c, err := NewClient(Config{SecretKey: "vsk_abc", ServerURL: "https://x.example", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if c.timeout != 2*time.Second {
		t.Fatalf("timeout = %v", c.timeout)
	}
}

func TestSiteVerifySuccess(t *testing.T) {
	var got map[string]any
	var gotHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if r.URL.Path != "/api/v1/siteverify" {
			t.Errorf("path = %s", r.URL.Path)
		}
		gotHeaders = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("bad request json: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"success":true,"sitekey":"pub_123","action":"signup","hostname":"app.example.com","challenge_ts":"2026-01-01T00:00:05Z","challenge_type":"image","error-codes":[]}`)
	}))
	defer srv.Close()

	c, err := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.SiteVerify(context.Background(), "vfy_token", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !resp.Success || resp.SiteKey != "pub_123" || resp.Action != "signup" || resp.Hostname != "app.example.com" || resp.ChallengeType != "image" {
		t.Fatalf("unexpected response: %+v", resp)
	}
	wantTS := time.Date(2026, 1, 1, 0, 0, 5, 0, time.UTC)
	if !resp.ChallengeTS.Equal(wantTS) {
		t.Fatalf("challenge_ts = %v, want %v", resp.ChallengeTS, wantTS)
	}
	if got["secret"] != "vsk_secret" || got["response"] != "vfy_token" {
		t.Fatalf("request body = %v", got)
	}
	if _, ok := got["remoteip"]; ok {
		t.Fatalf("remoteip should be omitted when empty: %v", got)
	}
	if gotHeaders.Get("Accept") != "application/json" {
		t.Fatalf("Accept = %q", gotHeaders.Get("Accept"))
	}
	if gotHeaders.Get("Content-Type") != "application/json" {
		t.Fatalf("Content-Type = %q", gotHeaders.Get("Content-Type"))
	}
}

func TestSiteVerifySendsRemoteIP(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		io.WriteString(w, `{"success":true,"action":"signup"}`)
	}))
	defer srv.Close()
	c, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL})
	if _, err := c.SiteVerify(context.Background(), "vfy_token", "203.0.113.10"); err != nil {
		t.Fatal(err)
	}
	if got["remoteip"] != "203.0.113.10" {
		t.Fatalf("remoteip = %v", got["remoteip"])
	}
}

func TestSiteVerifyErrorCodeMapping(t *testing.T) {
	tests := []struct {
		serverCode   string
		wantCode     string
		wantSentinel error
	}{
		{"missing-input-secret", CodeInvalidSecret, ErrInvalidSecret},
		{"invalid-input-secret", CodeInvalidSecret, ErrInvalidSecret},
		{"missing-input-response", CodeMissingToken, ErrMissingToken},
		{"invalid-input-response", CodeInvalidToken, ErrInvalidToken},
		{"timeout-or-duplicate", CodeTokenExpiredOrUsed, ErrTokenExpiredOrUsed},
		{"action-mismatch", CodeActionMismatch, ErrActionMismatch},
		{"ip-mismatch", CodeIPMismatch, ErrIPMismatch},
		{"missing-input-remoteip", CodeMissingRemoteIP, ErrMissingRemoteIP},
		{"something-else", CodeVerificationFailed, ErrVerificationFailed},
	}
	for _, tc := range tests {
		t.Run(tc.serverCode, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error-codes": []string{tc.serverCode}})
			}))
			defer srv.Close()
			c, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL})
			resp, err := c.SiteVerify(context.Background(), "vfy_token", "")
			if resp == nil || resp.Success {
				t.Fatalf("expected non-nil failure response, got %+v", resp)
			}
			if len(resp.ErrorCodes) != 1 || resp.ErrorCodes[0] != tc.serverCode {
				t.Fatalf("error codes = %v", resp.ErrorCodes)
			}
			var verr *Error
			if !errors.As(err, &verr) {
				t.Fatalf("expected *Error, got %T %v", err, err)
			}
			if verr.Code != tc.wantCode {
				t.Fatalf("code = %q, want %q", verr.Code, tc.wantCode)
			}
			if verr.StatusCode != 200 {
				t.Fatalf("status = %d, want 200", verr.StatusCode)
			}
			if !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantSentinel)
			}
			if len(verr.ErrorCodes) != 1 {
				t.Fatalf("Error.ErrorCodes = %v", verr.ErrorCodes)
			}
		})
	}
}

func TestSiteVerifyNoErrorCodes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"success":false}`)
	}))
	defer srv.Close()
	c, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL})
	resp, err := c.SiteVerify(context.Background(), "vfy_token", "")
	if resp == nil {
		t.Fatal("expected response")
	}
	var verr *Error
	if !errors.As(err, &verr) || verr.Code != CodeVerificationFailed {
		t.Fatalf("got %v", err)
	}
}

func TestSiteVerifyHTTPErrors(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantCode     string
		wantMessage  string
		wantSentinel error
	}{
		{"500", 500, `internal error`, CodeServerUnreachable, "", ErrServerUnreachable},
		{"503 json", 503, `{"error":{"code":"internal_error","message":"db down"}}`, CodeServerUnreachable, "", ErrServerUnreachable},
		{"429", 429, `{"error":{"code":"rate_limited","message":"slow down"}}`, CodeRateLimited, "slow down", ErrRateLimited},
		{"429 plain", 429, `slow down`, CodeRateLimited, "", ErrRateLimited},
		{"400 json", 400, `{"error":{"code":"invalid_request","message":"bad field"}}`, "invalid_request", "bad field", nil},
		{"404 plain", 404, `not found`, CodeInvalidServerResponse, "", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status == 429 {
					w.Header().Set("Retry-After", "30")
				}
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL})
			resp, err := c.SiteVerify(context.Background(), "vfy_token", "")
			if resp != nil {
				t.Fatalf("expected nil response, got %+v", resp)
			}
			var verr *Error
			if !errors.As(err, &verr) {
				t.Fatalf("expected *Error, got %T %v", err, err)
			}
			if verr.Code != tc.wantCode {
				t.Fatalf("code = %q, want %q", verr.Code, tc.wantCode)
			}
			if verr.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", verr.StatusCode, tc.status)
			}
			if tc.wantMessage != "" && verr.Message != tc.wantMessage {
				t.Fatalf("message = %q, want %q", verr.Message, tc.wantMessage)
			}
			if tc.wantSentinel != nil && !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantSentinel)
			}
		})
	}
}

func TestSiteVerifyMalformedJSON(t *testing.T) {
	for _, body := range []string{`not json`, `{"success":`, `[]`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, body)
		}))
		c, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL})
		_, err := c.SiteVerify(context.Background(), "vfy_token", "")
		var verr *Error
		if !errors.As(err, &verr) || verr.Code != CodeInvalidServerResponse {
			t.Fatalf("body %q: got %v", body, err)
		}
		srv.Close()
	}
}

func TestSiteVerifyUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	c, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: url})
	_, err := c.SiteVerify(context.Background(), "vfy_token", "")
	if !errors.Is(err, ErrServerUnreachable) {
		t.Fatalf("expected ErrServerUnreachable, got %v", err)
	}
	var verr *Error
	if !errors.As(err, &verr) || verr.Code != CodeServerUnreachable {
		t.Fatalf("got %v", err)
	}
}

func TestSiteVerifyContextCanceledAndTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)

	c, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL, Timeout: 50 * time.Millisecond})

	// Config timeout applies when the context has no deadline.
	start := time.Now()
	_, err := c.SiteVerify(context.Background(), "vfy_token", "")
	if !errors.Is(err, ErrServerUnreachable) {
		t.Fatalf("timeout: expected ErrServerUnreachable, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}

	// Already-canceled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.SiteVerify(ctx, "vfy_token", "")
	if !errors.Is(err, ErrServerUnreachable) {
		t.Fatalf("canceled: expected ErrServerUnreachable, got %v", err)
	}

	// Shorter caller deadline wins over client timeout.
	longTimeout, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL, Timeout: 5 * time.Second})
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	start = time.Now()
	_, err = longTimeout.SiteVerify(ctx2, "vfy_token", "")
	if !errors.Is(err, ErrServerUnreachable) {
		t.Fatalf("deadline: expected ErrServerUnreachable, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("deadline took too long: %v", elapsed)
	}
}

func TestSiteVerifyConcurrent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"success":true,"action":"signup"}`)
	}))
	defer srv.Close()
	c, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL})
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.SiteVerify(context.Background(), "vfy_token", "203.0.113.1"); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
}

func TestErrorUnwrapUnknownCode(t *testing.T) {
	e := &Error{Code: CodeInvalidServerResponse}
	if got := e.Unwrap(); got != nil {
		t.Fatalf("Unwrap = %v, want nil", got)
	}
	if e.Error() == "" {
		t.Fatal("empty Error()")
	}
}

func TestSiteVerifySendsAction(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var got map[string]any
		_ = json.NewDecoder(r.Body).Decode(&got)
		bodies = append(bodies, got)
		io.WriteString(w, `{"success":true,"action":"signup"}`)
	}))
	defer srv.Close()

	c, err := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL, Action: "signup"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.SiteVerify(context.Background(), "vfy_token", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SiteVerifyAction(context.Background(), "vfy_token", "", "login"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.SiteVerifyAction(context.Background(), "vfy_token", "", ""); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 3 {
		t.Fatalf("requests = %d", len(bodies))
	}
	if bodies[0]["action"] != "signup" {
		t.Fatalf("configured action not sent: %v", bodies[0])
	}
	if bodies[1]["action"] != "login" {
		t.Fatalf("explicit action not sent: %v", bodies[1])
	}
	if _, ok := bodies[2]["action"]; ok {
		t.Fatalf("empty action should be omitted: %v", bodies[2])
	}
}

func TestSiteVerifyParsesAssuranceAccessAgent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"success":true,"action":"signup","challenge_type":"agent_policy","assurance":1,"access":"limited","agent":{"class":"ai_search","crawler":"PerplexityBot","verified":true}}`)
	}))
	defer srv.Close()
	c, _ := NewClient(Config{SecretKey: "vsk_secret", ServerURL: srv.URL})
	resp, err := c.SiteVerify(context.Background(), "vfy_token", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.Assurance != 1 || resp.Access != "limited" {
		t.Fatalf("metadata = %+v", resp)
	}
	if resp.Agent == nil || resp.Agent.Class != "ai_search" || resp.Agent.Crawler != "PerplexityBot" || !resp.Agent.Verified {
		t.Fatalf("agent = %+v", resp.Agent)
	}
}
