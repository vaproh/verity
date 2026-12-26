package verity

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

type errorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// mockVerity simulates siteverify: it accepts the configured token and rejects
// every later use of the same token as timeout-or-duplicate.
func mockVerity(t *testing.T, action, wantSecret, wantRemoteIP string) (*httptest.Server, *int32) {
	t.Helper()
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		if r.URL.Path != "/api/v1/siteverify" || r.Method != http.MethodPost {
			http.Error(w, "bad path", 404)
			return
		}
		var in struct {
			Secret   string `json:"secret"`
			Response string `json:"response"`
			RemoteIP string `json:"remoteip"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, "bad body", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case in.Secret != wantSecret:
			io.WriteString(w, `{"success":false,"error-codes":["invalid-input-secret"]}`)
		case in.Response == "vfy_good":
			if wantRemoteIP != "" && in.RemoteIP != wantRemoteIP {
				t.Errorf("remoteip = %q, want %q", in.RemoteIP, wantRemoteIP)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true, "sitekey": "pub_test", "action": action, "hostname": "app.example.com",
				"challenge_ts": "2026-01-01T00:00:00Z", "challenge_type": "image", "error-codes": []string{},
			})
		case in.Response == "vfy_used":
			io.WriteString(w, `{"success":false,"error-codes":["timeout-or-duplicate"]}`)
		case in.Response == "vfy_bad":
			io.WriteString(w, `{"success":false,"error-codes":["invalid-input-response"]}`)
		default:
			io.WriteString(w, `{"success":false,"error-codes":["invalid-input-response"]}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestMiddlewareSuccess(t *testing.T) {
	srv, _ := mockVerity(t, "signup", "vsk_secret", "203.0.113.5")
	nextCalled := false
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL, Action: "signup"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.Header().Set("X-Handler", "yes")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, "created")
	}))

	req := httptest.NewRequest(http.MethodPost, "/signup", nil)
	req.RemoteAddr = "203.0.113.5:5555"
	req.Header.Set("X-Verity-Token", "vfy_good")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if !nextCalled {
		t.Fatal("next was not called")
	}
	if rec.Code != http.StatusCreated || rec.Body.String() != "created" || rec.Header().Get("X-Handler") != "yes" {
		t.Fatalf("handler response not preserved: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
}

func TestMiddlewareMissingToken(t *testing.T) {
	srv, calls := mockVerity(t, "signup", "vsk_secret", "")
	nextCalled := false
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{"email":"a@b.c"}`)))
	if nextCalled {
		t.Fatal("next must not be called without a token")
	}
	if atomic.LoadInt32(calls) != 0 {
		t.Fatal("siteverify must not be called without a token")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q", cc)
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad json: %v (%s)", err, rec.Body.String())
	}
	if body.Error.Code != CodeMissingToken || body.Error.Message != "missing verification token" {
		t.Fatalf("body = %+v", body)
	}
}

func TestMiddlewareTokenFromJSONBodyWithHeaderPreserved(t *testing.T) {
	srv, _ := mockVerity(t, "signup", "vsk_secret", "")
	var gotBody string
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL, Action: "signup"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodPost, "/signup", strings.NewReader(`{"email":"a@b.c"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Verity-Token", "vfy_good")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if gotBody != `{"email":"a@b.c"}` {
		t.Fatalf("JSON body changed: %q", gotBody)
	}
}

func TestMiddlewareFormToken(t *testing.T) {
	srv, _ := mockVerity(t, "signup", "vsk_secret", "")
	nextCalled := false
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL, Action: "signup"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
	}))
	req := httptest.NewRequest(http.MethodPost, "/signup", strings.NewReader(url.Values{"verity_token": {"vfy_good"}, "email": {"a@b.c"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !nextCalled || rec.Code != http.StatusOK {
		t.Fatalf("expected pass-through, status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestMiddlewareInvalidToken(t *testing.T) {
	srv, _ := mockVerity(t, "signup", "vsk_secret", "")
	nextCalled := false
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.Header.Set("X-Verity-Token", "vfy_bad")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if nextCalled {
		t.Fatal("next must not be called")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rec.Code)
	}
	var body errorBody
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != CodeInvalidToken {
		t.Fatalf("code = %q", body.Error.Code)
	}
	if strings.Contains(rec.Body.String(), "vfy_bad") {
		t.Fatal("error response leaked the token")
	}
}

func TestMiddlewareReplay(t *testing.T) {
	srv, _ := mockVerity(t, "signup", "vsk_secret", "")
	var nextCalls int32
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&nextCalls, 1)
		w.WriteHeader(http.StatusOK)
	}))
	do := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/x", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := do("vfy_good"); rec.Code != http.StatusOK {
		t.Fatalf("first use status = %d", rec.Code)
	}
	rec := do("vfy_used")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("replay status = %d, want 403", rec.Code)
	}
	var body errorBody
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != CodeTokenExpiredOrUsed {
		t.Fatalf("replay code = %q", body.Error.Code)
	}
	if atomic.LoadInt32(&nextCalls) != 1 {
		t.Fatalf("next called %d times", nextCalls)
	}
}

func TestMiddlewareActionMismatch(t *testing.T) {
	srv, _ := mockVerity(t, "login", "vsk_secret", "")
	nextCalled := false
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL, Action: "signup"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.Header.Set("X-Verity-Token", "vfy_good")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if nextCalled {
		t.Fatal("next must not be called on action mismatch")
	}
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d", rec.Code)
	}
	var body errorBody
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != CodeActionMismatch {
		t.Fatalf("code = %q", body.Error.Code)
	}
}

func TestMiddlewareEmptyActionAcceptsAny(t *testing.T) {
	srv, _ := mockVerity(t, "login", "vsk_secret", "")
	nextCalled := false
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.Header.Set("X-Verity-Token", "vfy_good")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if !nextCalled {
		t.Fatal("empty configured action should accept any action")
	}
}

func TestMiddlewareCustomTokenSource(t *testing.T) {
	srv, _ := mockVerity(t, "signup", "vsk_secret", "")
	nextCalled := false
	h := Middleware(Config{
		SecretKey: "vsk_secret", ServerURL: srv.URL, Action: "signup",
		TokenSource: func(r *http.Request) string { return r.Header.Get("X-Captcha") },
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.Header.Set("X-Captcha", "vfy_good")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !nextCalled || rec.Code != http.StatusOK {
		t.Fatalf("expected pass-through, status = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestMiddlewareOnErrorHook(t *testing.T) {
	srv, _ := mockVerity(t, "signup", "vsk_secret", "")

	var seen *Error
	h := Middleware(Config{
		SecretKey: "vsk_secret", ServerURL: srv.URL, Action: "signup",
		OnError: func(w http.ResponseWriter, r *http.Request, e *Error) bool {
			seen = e
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusTeapot)
			io.WriteString(w, "custom:"+e.Code)
			return true
		},
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Fatal("next must not be called") }))

	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.Header.Set("X-Verity-Token", "vfy_used")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTeapot || rec.Body.String() != "custom:token_expired_or_used" {
		t.Fatalf("custom response not used: %d %q", rec.Code, rec.Body.String())
	}
	if seen == nil || !errors.Is(seen, ErrTokenExpiredOrUsed) {
		t.Fatalf("hook error = %v", seen)
	}

	// Returning false falls back to the default JSON error.
	seen = nil
	h2 := Middleware(Config{
		SecretKey: "vsk_secret", ServerURL: srv.URL,
		OnError: func(w http.ResponseWriter, r *http.Request, e *Error) bool { seen = e; return false },
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/x", nil))
	if rec2.Code != http.StatusForbidden || rec2.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("default response: %d %v", rec2.Code, rec2.Header())
	}
	var body errorBody
	_ = json.Unmarshal(rec2.Body.Bytes(), &body)
	if body.Error.Code != CodeMissingToken || seen == nil || seen.Code != CodeMissingToken {
		t.Fatalf("body = %+v seen = %+v", body, seen)
	}
}

func TestMiddlewareServerFailures(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		body       string
		wantStatus int
		wantCode   string
	}{
		{"500", 500, "boom", http.StatusBadGateway, CodeServerUnreachable},
		{"503", 503, `{"error":{"code":"internal_error","message":"db down"}}`, http.StatusBadGateway, CodeServerUnreachable},
		{"429", 429, `{"error":{"code":"rate_limited","message":"slow down"}}`, http.StatusTooManyRequests, CodeRateLimited},
		{"invalid secret", 200, `{"success":false,"error-codes":["invalid-input-secret"]}`, http.StatusBadGateway, CodeInvalidSecret},
		{"malformed", 200, `not-json`, http.StatusBadGateway, CodeInvalidServerResponse},
		{"unexpected 400", 400, `{"error":{"code":"invalid_request","message":"bad"}}`, http.StatusBadGateway, "invalid_request"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			nextCalled := false
			h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
			req := httptest.NewRequest(http.MethodPost, "/x", nil)
			req.Header.Set("X-Verity-Token", "vfy_token")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if nextCalled {
				t.Fatal("next must not be called")
			}
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			var body errorBody
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("bad json: %v", err)
			}
			if body.Error.Code != tc.wantCode {
				t.Fatalf("code = %q, want %q", body.Error.Code, tc.wantCode)
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
			}
		})
	}
}

func TestMiddlewareUnreachable(t *testing.T) {
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := dead.URL
	dead.Close()
	nextCalled := false
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: url}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.Header.Set("X-Verity-Token", "vfy_good")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if nextCalled {
		t.Fatal("next must not be called")
	}
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	var body errorBody
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != CodeServerUnreachable {
		t.Fatalf("code = %q", body.Error.Code)
	}
}

func TestMiddlewareInvalidConfig(t *testing.T) {
	for _, cfg := range []Config{
		{ServerURL: "https://captcha.example.com"},
		{SecretKey: "vsk_secret"},
		{SecretKey: "vsk_secret", ServerURL: "not-a-url"},
	} {
		nextCalled := false
		h := Middleware(cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/x", nil))
		if nextCalled {
			t.Fatal("next must not be called")
		}
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		var body errorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("bad json: %v", err)
		}
		if body.Error.Code != CodeInvalidConfig {
			t.Fatalf("code = %q", body.Error.Code)
		}
		if rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("headers = %v", rec.Header())
		}
	}
}

func TestMiddlewareCustomRemoteIPAndTimeout(t *testing.T) {
	srv, _ := mockVerity(t, "signup", "vsk_secret", "198.51.100.7")
	nextCalled := false
	h := Middleware(Config{
		SecretKey: "vsk_secret", ServerURL: srv.URL, Action: "signup",
		RemoteIP: func(r *http.Request) string { return r.Header.Get("X-Real-IP") },
	}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { nextCalled = true }))
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.RemoteAddr = "10.0.0.1:1234"
	req.Header.Set("X-Real-IP", "198.51.100.7")
	req.Header.Set("X-Verity-Token", "vfy_good")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if !nextCalled || rec.Code != http.StatusOK {
		t.Fatalf("expected pass-through, status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestMiddlewareSendsConfiguredAction(t *testing.T) {
	var gotAction string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Action string `json:"action"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		gotAction = in.Action
		io.WriteString(w, `{"success":true,"sitekey":"pub_test","action":"signup","assurance":2,"error-codes":[]}`)
	}))
	defer srv.Close()
	h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL, Action: "signup"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	req := httptest.NewRequest(http.MethodPost, "/x", nil)
	req.Header.Set("X-Verity-Token", "vfy_good")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", rec.Code, rec.Body.String())
	}
	if gotAction != "signup" {
		t.Fatalf("siteverify action = %q, want signup", gotAction)
	}
}

func TestMiddlewareAssuranceAndLimitedAccess(t *testing.T) {
	var response string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, response)
	}))
	defer srv.Close()

	run := func(body string, opts ...MiddlewareOption) (*httptest.ResponseRecorder, *SiteVerifyResponse, bool) {
		response = body
		nextCalled := false
		var seen *SiteVerifyResponse
		h := Middleware(Config{SecretKey: "vsk_secret", ServerURL: srv.URL}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			nextCalled = true
			seen = ResultFromContext(r.Context())
		}), opts...)
		req := httptest.NewRequest(http.MethodPost, "/x", nil)
		req.Header.Set("X-Verity-Token", "vfy_good")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec, seen, nextCalled
	}

	low := `{"success":true,"action":"signup","assurance":1,"challenge_type":"pow","error-codes":[]}`
	rec, _, next := run(low, WithRequireAssurance(2))
	if next || rec.Code != http.StatusForbidden {
		t.Fatalf("low assurance should be rejected: next=%v status=%d", next, rec.Code)
	}
	var body errorBody
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != CodeInsufficientAssurance {
		t.Fatalf("code = %q", body.Error.Code)
	}

	rec, seen, next := run(low, WithRequireAssurance(1))
	if !next || rec.Code != http.StatusOK || seen == nil || seen.Assurance != 1 {
		t.Fatalf("assurance meeting threshold should pass: next=%v status=%d seen=%+v", next, rec.Code, seen)
	}

	limited := `{"success":true,"action":"signup","assurance":1,"access":"limited","challenge_type":"agent_policy","error-codes":[],"agent":{"class":"ai_search","crawler":"PerplexityBot","verified":true}}`
	rec, _, next = run(limited)
	if next || rec.Code != http.StatusForbidden {
		t.Fatalf("limited token should be rejected by default: next=%v status=%d", next, rec.Code)
	}
	body = errorBody{}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != CodeLimitedAccess {
		t.Fatalf("code = %q", body.Error.Code)
	}

	rec, seen, next = run(limited, WithAllowLimited(true))
	if !next || rec.Code != http.StatusOK || seen == nil || seen.Access != "limited" || seen.Agent == nil || seen.Agent.Class != "ai_search" {
		t.Fatalf("limited token should pass when allowed: next=%v status=%d seen=%+v", next, rec.Code, seen)
	}

	rec, _, next = run(limited, WithAllowLimited(true), WithRequireAssurance(2))
	if next || rec.Code != http.StatusForbidden {
		t.Fatalf("limited token below required assurance should be rejected: next=%v status=%d", next, rec.Code)
	}
	body = errorBody{}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Error.Code != CodeInsufficientAssurance {
		t.Fatalf("code = %q", body.Error.Code)
	}

	unknown := `{"success":true,"action":"signup","assurance":2,"access":"superadmin","challenge_type":"agent_policy","error-codes":[]}`
	for _, opts := range [][]MiddlewareOption{nil, {WithAllowLimited(true)}} {
		rec, _, next = run(unknown, opts...)
		if next || rec.Code != http.StatusForbidden {
			t.Fatalf("unknown access should be rejected: opts=%v next=%v status=%d", opts, next, rec.Code)
		}
		body = errorBody{}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if body.Error.Code != CodeLimitedAccess {
			t.Fatalf("unknown access code = %q", body.Error.Code)
		}
	}
	full := `{"success":true,"action":"signup","assurance":2,"access":"full","challenge_type":"agent_policy","error-codes":[]}`
	rec, seen, next = run(full)
	if !next || rec.Code != http.StatusOK || seen == nil || seen.Access != "full" {
		t.Fatalf("full access should pass: next=%v status=%d seen=%+v", next, rec.Code, seen)
	}
}
