// Command passkeys-server is an illustrative, stdlib-only companion to
// examples/passkeys/README.md. It shows where a passkey (WebAuthn) step-up
// check belongs next to Verity's verification middleware.
//
// It deliberately does NOT implement WebAuthn verification: the ceremony
// endpoints answer 501 and the README shows the go-webauthn calls to add.
// Do not ship this file as-is.
//
// Run from examples/passkeys:
//
//	VERITY_SECRET_KEY=vsk_... VERITY_SERVER_URL=http://localhost:8080 \
//	  go run ./server
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/vaproh/verity/sdk/go/verity"
)

const (
	// Assurance levels used by this example:
	//   1 = a Verity token for this action was verified for this session
	//   2 = plus a passkey assertion within the step-up window
	assuranceVerity  = 1
	assurancePasskey = 2
	stepUpWindow     = 5 * time.Minute

	sessionCookie = "passkey_demo_session"
)

type session struct {
	ID         string
	VerifiedAt time.Time
	// AssuredAt is the last successful passkey step-up. Zero until then; the
	// real value is set only after the server verifies a WebAuthn assertion.
	AssuredAt time.Time
}

func (s *session) assurance(now time.Time) int {
	if !s.AssuredAt.IsZero() && now.Sub(s.AssuredAt) <= stepUpWindow {
		return assurancePasskey
	}
	return assuranceVerity
}

type app struct {
	mu         sync.Mutex
	sessions   map[string]*session
	verity     verity.Config
	clientPath string
	now        func() time.Time
}

func (a *app) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a *app) routes() http.Handler {
	mux := http.NewServeMux()

	loginVerity := a.verity
	loginVerity.Action = "login"
	sensitiveVerity := a.verity
	sensitiveVerity.Action = "sensitive"

	// Verity middleware first: the request must carry a single-use Verity
	// token for the matching action. The handler then opens/uses the app
	// session at assurance 1.
	mux.Handle("POST /session", verity.Middleware(loginVerity, http.HandlerFunc(a.createSession)))
	mux.HandleFunc("GET /session", a.getSession)

	// Sensitive route: Verity token for action "sensitive" AND a session whose
	// passkey step-up is fresh (assurance 2).
	mux.Handle("POST /account/sensitive",
		verity.Middleware(sensitiveVerity, a.requireAssurance(assurancePasskey, http.HandlerFunc(a.sensitiveAction))))

	// WebAuthn ceremony endpoints. These are placeholders: see README.md for
	// the go-webauthn calls that belong here.
	mux.HandleFunc("POST /passkeys/register/begin", func(w http.ResponseWriter, r *http.Request) {
		writeNotImplemented(w, "register/begin", "webAuthn.BeginRegistration(user); persist *webauthn.SessionData server-side")
	})
	mux.HandleFunc("POST /passkeys/register/finish", func(w http.ResponseWriter, r *http.Request) {
		writeNotImplemented(w, "register/finish", "webAuthn.FinishRegistration(user, *sessionData, r); store the returned credential")
	})
	mux.HandleFunc("POST /passkeys/step-up/begin", a.stepUpBegin)
	mux.HandleFunc("POST /passkeys/step-up/finish", a.stepUpFinish)

	mux.HandleFunc("GET /client.html", a.serveClient)
	mux.HandleFunc("GET /{$}", a.serveClient)
	return mux
}

func (a *app) createSession(w http.ResponseWriter, r *http.Request) {
	id, err := newSessionID()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
		return
	}
	now := a.clock()
	s := &session{ID: id, VerifiedAt: now}
	a.mu.Lock()
	a.sessions[id] = s
	a.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		MaxAge:   3600,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"assurance":   assuranceVerity,
		"verified_at": now.UTC().Format(time.RFC3339),
	})
}

func (a *app) getSession(w http.ResponseWriter, r *http.Request) {
	s := a.sessionFrom(r)
	if s == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "session_required"})
		return
	}
	out := map[string]any{
		"assurance":   s.assurance(a.clock()),
		"verified_at": s.VerifiedAt.UTC().Format(time.RFC3339),
	}
	if !s.AssuredAt.IsZero() {
		out["assured_at"] = s.AssuredAt.UTC().Format(time.RFC3339)
	}
	writeJSON(w, http.StatusOK, out)
}

// requireAssurance gates next on the session's current assurance level. Put it
// AFTER verity.Middleware so a fresh Verity token is always required too.
func (a *app) requireAssurance(level int, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := a.sessionFrom(r)
		if s == nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{
				"error":   "session_required",
				"message": "verify a Verity token at POST /session first",
			})
			return
		}
		current := s.assurance(a.clock())
		if current < level {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":     "passkey_required",
				"assurance": current,
				"required":  level,
				"step_up":   "POST /passkeys/step-up/begin",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *app) sensitiveAction(w http.ResponseWriter, r *http.Request) {
	s := a.sessionFrom(r)
	if s == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "session_required"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"assurance": s.assurance(a.clock()),
		"action":    "sensitive",
	})
}

func (a *app) stepUpBegin(w http.ResponseWriter, r *http.Request) {
	if a.sessionFrom(r) == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "session_required"})
		return
	}
	// Real implementation:
	//   assertion, sessionData, err := webAuthn.BeginLogin(user)
	//   store *sessionData in the server-side session (never in a cookie the
	//   client can edit); respond with assertion (PublicKeyCredentialRequestOptions).
	writeNotImplemented(w, "step-up/begin", "webAuthn.BeginLogin(user); store *webauthn.SessionData server-side; return the assertion options")
}

func (a *app) stepUpFinish(w http.ResponseWriter, r *http.Request) {
	s := a.sessionFrom(r)
	if s == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "session_required"})
		return
	}
	// Real implementation:
	//   credential, err := webAuthn.FinishLogin(user, *sessionData, r)
	//   if err != nil { reject }
	//   persist credential.Authenticator.SignCount (reject regressions), then:
	//   s.AssuredAt = a.clock()
	_ = s
	writeNotImplemented(w, "step-up/finish", "webAuthn.FinishLogin(user, *sessionData, r); on success persist sign count and set session.AssuredAt = now")
}

func (a *app) sessionFrom(r *http.Request) *session {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions[c.Value]
}

func (a *app) serveClient(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, a.clientPath)
}

func newSessionID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeNotImplemented(w http.ResponseWriter, step, hint string) {
	writeJSON(w, http.StatusNotImplemented, map[string]string{
		"error": "not_implemented",
		"step":  step,
		"hint":  hint,
		"see":   "examples/passkeys/README.md",
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	addr := flag.String("addr", "127.0.0.1:3000", "listen address")
	clientPath := flag.String("client", "../client.html", "path to client.html")
	flag.Parse()

	cfg := verity.Config{
		SecretKey: os.Getenv("VERITY_SECRET_KEY"),
		ServerURL: os.Getenv("VERITY_SERVER_URL"),
		Timeout:   5 * time.Second,
		Action:    "login",
	}
	if cfg.SecretKey == "" || cfg.ServerURL == "" {
		log.Fatal("set VERITY_SECRET_KEY (vsk_...) and VERITY_SERVER_URL (for example http://localhost:8080)")
	}
	a := &app{sessions: make(map[string]*session), verity: cfg, clientPath: *clientPath}
	log.Printf("passkey example on http://%s — illustrative only: WebAuthn ceremony endpoints return 501", *addr)
	log.Fatal(http.ListenAndServe(*addr, a.routes()))
}
