package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStepUpFlow(t *testing.T) {
	s := newServer()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /step-up/begin", s.begin)
	mux.HandleFunc("POST /step-up/finish", s.finish)
	mux.HandleFunc("POST /action/sensitive", s.sensitive)
	call := func(method, path string, body any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	rec := call("POST", "/step-up/begin", map[string]any{"account": "acct_1", "action": "export", "session": "ses_1"})
	if rec.Code != 200 {
		t.Fatalf("begin: %d %s", rec.Code, rec.Body)
	}
	var begun struct {
		Code string `json:"code_demo_only"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &begun)
	if len(begun.Code) != 6 {
		t.Fatalf("code: %q", begun.Code)
	}
	rec = call("POST", "/action/sensitive", map[string]any{"account": "acct_1", "action": "export", "session": "ses_1", "verity_assurance": 2})
	if rec.Code != 403 {
		t.Fatalf("missing step-up: %d", rec.Code)
	}
	rec = call("POST", "/step-up/finish", map[string]any{"session": "ses_1", "code": "000000"})
	if rec.Code != 401 {
		t.Fatalf("wrong code accepted: %d", rec.Code)
	}
	// Begin again because the wrong code keeps the challenge; finish with right code.
	rec = call("POST", "/step-up/finish", map[string]any{"session": "ses_1", "code": begun.Code})
	if rec.Code != 200 {
		t.Fatalf("finish: %d %s", rec.Code, rec.Body)
	}
	var fin struct {
		Token string `json:"step_up_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &fin)
	if fin.Token == "" {
		t.Fatal("missing token")
	}
	rec = call("POST", "/action/sensitive", map[string]any{"account": "acct_1", "action": "export", "session": "ses_1", "verity_assurance": 2, "step_up_token": fin.Token})
	if rec.Code != 200 {
		t.Fatalf("sensitive action: %d %s", rec.Code, rec.Body)
	}
	rec = call("POST", "/action/sensitive", map[string]any{"account": "acct_2", "action": "export", "session": "ses_1", "verity_assurance": 2, "step_up_token": fin.Token})
	if rec.Code != 403 {
		t.Fatalf("tampered account accepted: %d", rec.Code)
	}
}
