// Command step-up demonstrates post-quantum step-up verification for sensitive
// actions without WebAuthn/passkeys (which are elliptic-curve based). It shows
// the pattern: a fresh one-time code delivered out of band, validated
// server-side, minting a short-lived ML-DSA-65 signed step-up token bound to
// account and action.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/vaproh/verity/internal/pq"
)

type stepUp struct {
	codeMAC   string
	account   string
	action    string
	session   string
	expiresAt time.Time
}

type server struct {
	mu         sync.Mutex
	key        []byte
	signer     *pq.EdgeSigner
	challenges map[string]stepUp
	now        func() time.Time
}

func newServer() *server {
	signer, _, err := pq.NewRandomEdgeSigner()
	if err != nil {
		panic(err)
	}
	key := make([]byte, 64)
	if _, err := rand.Read(key); err != nil {
		panic(err)
	}
	return &server{key: key, signer: signer, challenges: map[string]stepUp{}, now: time.Now}
}

func (s *server) codeMAC(session, code string) string {
	return pq.MAC(s.key, "stepup:"+session+":"+code)
}

func (s *server) begin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Account string `json:"account"`
		Action  string `json:"action"`
		Session string `json:"session"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || req.Account == "" || req.Session == "" {
		http.Error(w, `{"error":"bad_request"}`, 400)
		return
	}
	if req.Action == "" {
		req.Action = "sensitive_action"
	}
	n, _ := rand.Int(rand.Reader, big.NewInt(1000000))
	code := fmt.Sprintf("%06d", n.Int64())
	now := s.now().UTC()
	s.mu.Lock()
	s.challenges[req.Session] = stepUp{
		codeMAC: s.codeMAC(req.Session, code), account: req.Account, action: req.Action,
		session: req.Session, expiresAt: now.Add(5 * time.Minute),
	}
	s.mu.Unlock()
	// Demo only: a real deployment delivers the code via email/SMS/authenticator.
	writeJSON(w, 200, map[string]any{"delivered_via": "demo", "code_demo_only": code, "expires_in": 300})
}

func (s *server) finish(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Session string `json:"session"`
		Code    string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || req.Session == "" || len(req.Code) != 6 {
		http.Error(w, `{"error":"bad_request"}`, 400)
		return
	}
	now := s.now().UTC()
	s.mu.Lock()
	st, ok := s.challenges[req.Session]
	if ok && now.Before(st.expiresAt) && strings.TrimSpace(req.Code) != "" {
		// constant-time MAC compare without an explicit crypto import
		if pqMACEqual(s.codeMAC(req.Session, strings.TrimSpace(req.Code)), st.codeMAC) {
			delete(s.challenges, req.Session)
			s.mu.Unlock()
			claims, _ := json.Marshal(map[string]any{
				"sub": st.account, "action": st.action, "session": st.session,
				"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "aud": "step-up",
			})
			body := base64.RawURLEncoding.EncodeToString(claims)
			sig, err := s.signer.Sign([]byte(body))
			if err != nil {
				http.Error(w, `{"error":"sign_failed"}`, 500)
				return
			}
			writeJSON(w, 200, map[string]any{"step_up_token": "su_" + body + "." + sig, "expires_in": 300})
			return
		}
	}
	if ok && !now.Before(st.expiresAt) {
		delete(s.challenges, req.Session)
	}
	s.mu.Unlock()
	http.Error(w, `{"error":"invalid_or_expired_code"}`, 401)
}

func (s *server) sensitive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Account       string `json:"account"`
		Action        string `json:"action"`
		Session       string `json:"session"`
		StepUpToken   string `json:"step_up_token"`
		VerityToken   string `json:"verity_token"`
		VerityAssured int    `json:"verity_assurance"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req); err != nil {
		http.Error(w, `{"error":"bad_request"}`, 400)
		return
	}
	if req.VerityAssured < 2 {
		writeJSON(w, 403, map[string]any{"error": "verity_assurance_required", "required": 2, "step_up": "POST /step-up/begin"})
		return
	}
	if !s.verifyStepUp(req.StepUpToken, req.Account, req.Action, req.Session) {
		writeJSON(w, 403, map[string]any{"error": "step_up_required", "required": 1, "step_up": "POST /step-up/begin"})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "assurance": 2, "account": req.Account, "action": req.Action})
}

func (s *server) verifyStepUp(token, account, action, session string) bool {
	if !strings.HasPrefix(token, "su_") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(token, "su_"), ".")
	if len(parts) != 2 {
		return false
	}
	if err := pq.VerifyEdgeSignature(s.signer.PublicKey(), []byte(parts[0]), parts[1]); err != nil {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var c struct {
		Sub, Action, Session, Aud string
		Iat, Exp                  int64
	}
	if json.Unmarshal(raw, &c) != nil || c.Aud != "step-up" || s.now().UTC().Unix() > c.Exp || s.now().UTC().Unix() < c.Iat-5 {
		return false
	}
	return c.Sub == account && c.Action == action && c.Session == session
}

func pqMACEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8091", "listen address")
	flag.Parse()
	s := newServer()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /step-up/begin", s.begin)
	mux.HandleFunc("POST /step-up/finish", s.finish)
	mux.HandleFunc("POST /action/sensitive", s.sensitive)
	mux.HandleFunc("GET /step-up/public-key", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"algorithm": "ML-DSA-65", "public_key": s.signer.PublicKey()})
	})
	log.Printf("step-up example on http://%s (PQ one-time code + ML-DSA-65 token; no passkeys)", *addr)
	log.Fatal(http.ListenAndServe(*addr, mux))
}
