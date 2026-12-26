package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newTestApp() (*app, *session) {
	a := &app{sessions: make(map[string]*session)}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	a.now = func() time.Time { return now }
	s := &session{ID: "sess-1", VerifiedAt: now}
	a.sessions[s.ID] = s
	return a, s
}

func callSensitive(a *app, withCookie bool) *httptest.ResponseRecorder {
	handler := a.requireAssurance(assurancePasskey, http.HandlerFunc(a.sensitiveAction))
	req := httptest.NewRequest(http.MethodPost, "/account/sensitive", nil)
	if withCookie {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "sess-1"})
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestRequireAssuranceBlocksSessionWithoutPasskey(t *testing.T) {
	a, _ := newTestApp()
	rec := callSensitive(a, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["error"] != "passkey_required" || body["required"] != float64(2) || body["assurance"] != float64(1) {
		t.Errorf("unexpected body: %v", body)
	}
}

func TestRequireAssuranceRequiresSession(t *testing.T) {
	a, _ := newTestApp()
	rec := callSensitive(a, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401; body = %s", rec.Code, rec.Body.String())
	}
}

func TestRequireAssurancePassesWithFreshStepUp(t *testing.T) {
	a, s := newTestApp()
	s.AssuredAt = a.clock()
	rec := callSensitive(a, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if body["ok"] != true || body["assurance"] != float64(2) {
		t.Errorf("unexpected body: %v", body)
	}
}

func TestRequireAssuranceRejectsStaleStepUp(t *testing.T) {
	a, s := newTestApp()
	s.AssuredAt = a.clock().Add(-stepUpWindow - time.Second)
	rec := callSensitive(a, true)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", rec.Code, rec.Body.String())
	}
}

func TestSessionAssuranceLevels(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	s := &session{VerifiedAt: now}
	if got := s.assurance(now); got != assuranceVerity {
		t.Errorf("assurance before step-up = %d, want %d", got, assuranceVerity)
	}
	s.AssuredAt = now.Add(-time.Minute)
	if got := s.assurance(now); got != assurancePasskey {
		t.Errorf("assurance within window = %d, want %d", got, assurancePasskey)
	}
	s.AssuredAt = now.Add(-stepUpWindow)
	if got := s.assurance(now); got != assurancePasskey {
		t.Errorf("assurance at window edge = %d, want %d", got, assurancePasskey)
	}
	s.AssuredAt = now.Add(-stepUpWindow - time.Nanosecond)
	if got := s.assurance(now); got != assuranceVerity {
		t.Errorf("assurance past window = %d, want %d", got, assuranceVerity)
	}
}

func TestCeremonyEndpointsAreExplicitlyNotImplemented(t *testing.T) {
	a, _ := newTestApp()
	a.routes()
	for _, path := range []string{"/passkeys/register/begin", "/passkeys/register/finish"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		a.routes().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotImplemented {
			t.Errorf("%s status = %d, want 501", path, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/passkeys/step-up/begin", nil)
	rec := httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("step-up/begin without session status = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/passkeys/step-up/finish", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: "sess-1"})
	rec = httptest.NewRecorder()
	a.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Errorf("step-up/finish with session status = %d, want 501", rec.Code)
	}
}
