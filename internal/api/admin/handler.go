// Package admin implements Verity's authenticated administration API.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/assets"
	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/engine"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/ratelimit"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

const (
	adminCookieName = "verity_admin"
	adminSessionTTL = 12 * time.Hour
	// adminSessionIdleTTL ends a session after this much inactivity.
	adminSessionIdleTTL = 30 * time.Minute
	// adminLoginMaxFailures consecutive password failures for one client IP
	// lock sign-in for adminLoginLockout.
	adminLoginMaxFailures = 10
	adminLoginLockout     = 15 * time.Minute
	metaAdminHash         = "admin_password_hash"
	maxLoginBody          = 4 << 10
)

type adminSession struct {
	ID         string
	Username   string
	CSRF       string
	ExpiresAt  time.Time
	LastSeenAt time.Time
	Scope      string // read | site | full for API-key auth; empty for cookie sessions
	SiteID     string // site restriction for site-scoped API keys
	Bearer     bool
}

// Handler serves /api/v1/admin/*.
type Handler struct {
	Cfg     *config.Config
	Store   storage.Store
	Assets  *assets.Service
	Engine  *engine.Engine
	IP      *middleware.ClientIP
	Log     *slog.Logger
	Version string

	limiter       *ratelimit.Limiter
	webhooks      *webhookDispatcher
	configHash    string // hash of the password from configuration (hashed at startup if plaintext)
	passwordSrc   string // informational: "config" or "database"
	sessionKey    []byte
	mu            sync.Mutex
	sessions      map[string]*adminSession
	loginFailures map[string]*loginFailure
	now           func() time.Time
	cookieSecure  bool
}

// NewHandler builds the admin handler and hashes any plaintext configured password.
func NewHandler(ctx context.Context, cfg *config.Config, store storage.Store, assetSvc *assets.Service, eng *engine.Engine, ip *middleware.ClientIP, version string, logger *slog.Logger) (*Handler, error) {
	if logger == nil {
		logger = slog.Default()
	}
	h := &Handler{
		Cfg: cfg, Store: store, Assets: assetSvc, Engine: eng, IP: ip, Log: logger, Version: version,
		limiter: ratelimit.NewLimiter(), sessions: make(map[string]*adminSession),
		loginFailures: make(map[string]*loginFailure),
		now:           time.Now, cookieSecure: cfg.IsHTTPS(),
	}
	if cfg.Admin.PasswordHash != "" {
		h.configHash = cfg.Admin.PasswordHash
	} else {
		hash, err := token.HashPassword(cfg.Admin.Password)
		if err != nil {
			return nil, errors.New("admin: hash configured password: " + err.Error())
		}
		h.configHash = hash
	}
	h.sessionKey = make([]byte, 32)
	if _, err := rand.Read(h.sessionKey); err != nil {
		return nil, err
	}
	h.webhooks = newWebhookDispatcher(store, logger)
	if eng != nil {
		eng.SetWebhookSink(h.webhooks.Emit)
	}
	// Determine the effective password source (a password changed via the
	// dashboard is stored in the meta table).
	if _, err := store.GetMeta(ctx, metaAdminHash); err == nil {
		h.passwordSrc = "database"
	} else {
		h.passwordSrc = "config"
	}
	return h, nil
}

func (h *Handler) effectivePasswordHash(ctx context.Context) (string, error) {
	if v, err := h.Store.GetMeta(ctx, metaAdminHash); err == nil && v != "" {
		return v, nil
	} else if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return "", err
	}
	return h.configHash, nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (h *Handler) signSessionID(sid string) string {
	return sid + "." + pq.MAC(h.sessionKey, sid)
}

func (h *Handler) parseSessionCookie(r *http.Request) *adminSession {
	c, err := r.Cookie(adminCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	sid, sig, ok := strings.Cut(c.Value, ".")
	if !ok || sid == "" || sig == "" {
		return nil
	}
	want := pq.MAC(h.sessionKey, sid)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return nil
	}
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.sessions[sid]
	if s == nil {
		return nil
	}
	if !s.ExpiresAt.After(now) || !s.LastSeenAt.Add(adminSessionIdleTTL).After(now) {
		delete(h.sessions, sid)
		return nil
	}
	// Sliding idle timeout: authenticated requests keep the session alive.
	s.LastSeenAt = now
	cp := *s
	return &cp
}

func (h *Handler) setAdminCookie(w http.ResponseWriter, sid string) {
	http.SetCookie(w, &http.Cookie{
		Name: adminCookieName, Value: h.signSessionID(sid), Path: "/",
		MaxAge: int(adminSessionTTL.Seconds()), HttpOnly: true, Secure: h.cookieSecure, SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) clearAdminCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: adminCookieName, Value: "", Path: "/", MaxAge: -1, Expires: time.Unix(1, 0),
		HttpOnly: true, Secure: h.cookieSecure, SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) audit(ctx context.Context, siteID, event, level, message string, data any) {
	raw := json.RawMessage("{}")
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			raw = b
		}
	}
	entry := &domain.AuditLog{TS: h.now(), SiteID: siteID, Actor: "admin", Event: event, Level: level, Message: message, Data: raw}
	if err := h.Store.InsertAudit(ctx, entry); err != nil {
		h.Log.Warn("audit insert failed", "event", event, "error", err)
	}
	if h.webhooks != nil && isWebhookEvent(event) {
		h.webhooks.Emit(siteID, event, data)
	}
}

type authedFunc func(w http.ResponseWriter, r *http.Request, s *adminSession)

// authed wraps an admin handler with authentication, rate limiting, origin
// checking and CSRF validation for mutating methods.
func (h *Handler) authed(fn authedFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if authz := r.Header.Get("Authorization"); authz != "" {
			k := h.authenticateBearer(r.Context(), authz)
			if k == nil {
				middleware.WriteError(w, http.StatusUnauthorized, "unauthorized", "invalid or revoked API key")
				return
			}
			if ok, retry := h.limiter.Allow("admin:key:"+k.ID, h.Cfg.Limits.AdminRequestsPerMinute, h.now()); !ok {
				setRetryAfter(w, retry)
				middleware.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
				return
			}
			if !bearerAllowed(k, r) {
				middleware.WriteError(w, http.StatusForbidden, "scope_forbidden", "API key scope does not allow this request")
				return
			}
			_ = h.Store.TouchAPIKey(r.Context(), k.ID, h.now().UTC())
			siteID := ""
			if k.SiteID != nil {
				siteID = *k.SiteID
			}
			fn(w, r, &adminSession{ID: "key:" + k.ID, Username: "api-key:" + k.Name, Scope: k.Scope, SiteID: siteID, Bearer: true})
			return
		}
		s := h.parseSessionCookie(r)
		if s == nil {
			middleware.WriteError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if ok, retry := h.limiter.Allow("admin:req:"+s.ID, h.Cfg.Limits.AdminRequestsPerMinute, h.now()); !ok {
			setRetryAfter(w, retry)
			middleware.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
			if !middleware.SameOrigin(r, h.IP.Scheme(r)) {
				middleware.WriteError(w, http.StatusForbidden, "origin_not_allowed", "cross-origin admin requests are not allowed")
				return
			}
			got := r.Header.Get("X-CSRF-Token")
			if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.CSRF)) != 1 {
				middleware.WriteError(w, http.StatusForbidden, "csrf_failed", "missing or invalid CSRF token")
				return
			}
		}
		fn(w, r, s)
	}
}

func (h *Handler) authenticateBearer(ctx context.Context, header string) *domain.AdminAPIKey {
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return nil
	}
	raw := strings.TrimSpace(parts[1])
	if !strings.HasPrefix(raw, "vak_") || len(raw) > 256 {
		return nil
	}
	k, err := h.Store.GetAPIKeyByHash(ctx, token.Hash(raw))
	if err != nil || k.RevokedAt != nil {
		return nil
	}
	return k
}

func bearerAllowed(k *domain.AdminAPIKey, r *http.Request) bool {
	switch k.Scope {
	case "full":
		return true
	case "read":
		return r.Method == http.MethodGet
	case "site":
		if k.SiteID == nil || *k.SiteID == "" {
			return false
		}
		if r.URL.Path == "/api/v1/admin/sites" && r.Method == http.MethodGet {
			return true
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/admin/sites/")
		if !ok {
			return false
		}
		id, _, _ := strings.Cut(rest, "/")
		return id != "" && id == *k.SiteID
	default:
		return false
	}
}

func setRetryAfter(w http.ResponseWriter, retry time.Duration) {
	secs := int(retry.Seconds() + 0.999)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", itoa(secs))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// --- auth endpoints ---

type loginRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	VerityToken string `json:"verity_token,omitempty"`
}

// Login handles POST /api/v1/admin/login.
func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	now := h.now()
	ipHash := h.Engine.HashIP(h.IP.Resolve(r))
	if ok, retry := h.limiter.Allow("admin:login:"+ipHash, h.Cfg.Limits.AdminLoginPerMinute, now); !ok {
		setRetryAfter(w, retry)
		middleware.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts, try again later")
		return
	}
	if !middleware.SameOrigin(r, h.IP.Scheme(r)) {
		middleware.WriteError(w, http.StatusForbidden, "origin_not_allowed", "cross-origin admin requests are not allowed")
		return
	}
	if locked, retry := h.loginLocked(ipHash, now); locked {
		h.auditLoginLocked(r.Context(), ipHash, now, retry)
		setRetryAfter(w, retry)
		middleware.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many failed sign-in attempts, try again later")
		return
	}
	var req loginRequest
	if err := middleware.DecodeJSON(r, maxLoginBody, &req); err != nil {
		if errors.Is(err, middleware.ErrBodyTooLarge) {
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
			return
		}
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	// When enabled, a valid Verity verification token is required before the
	// password is checked. The token is consumed atomically even if the
	// password is wrong, so every attempt needs a fresh challenge.
	if required, err := h.loginChallengeRequired(r.Context()); err != nil {
		h.Log.Error("admin login challenge lookup failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	} else if required {
		if strings.TrimSpace(req.VerityToken) == "" {
			middleware.WriteError(w, http.StatusForbidden, "challenge_required", "complete the Verity verification to sign in")
			return
		}
		if h.Engine == nil {
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		if err := h.Engine.VerifyAdminLoginToken(r.Context(), req.VerityToken, ipHash); err != nil {
			if errors.Is(err, engine.ErrInvalidAdminChallenge) || errors.Is(err, engine.ErrAdminChallengeRequired) {
				middleware.WriteError(w, http.StatusForbidden, "invalid_challenge", "Verity verification failed or expired; complete it again")
				return
			}
			h.Log.Error("admin login challenge verify failed", "error", err)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
	}
	// Reject absurdly long passwords before spending password KDF work.
	if utf8.RuneCountInString(req.Password) > token.MaxPasswordLength {
		h.audit(r.Context(), "", "admin.login_failed", "warn", "failed administrator login", map[string]any{"ip_hash": ipHash})
		h.recordLoginFailure(r.Context(), ipHash, now)
		middleware.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	hash, err := h.effectivePasswordHash(r.Context())
	if err != nil {
		h.Log.Error("admin password lookup failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	// Always run the password verifier to keep timing independent of whether
	// the username was correct.
	passOK := token.VerifyPassword(hash, req.Password)
	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(h.Cfg.Admin.Username)) == 1
	if !passOK || !userOK {
		h.audit(r.Context(), "", "admin.login_failed", "warn", "failed administrator login", map[string]any{"ip_hash": ipHash})
		h.recordLoginFailure(r.Context(), ipHash, now)
		middleware.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	h.clearLoginFailures(ipHash)
	sid, err := randomToken(24)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	csrf, err := token.Random(24)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.mu.Lock()
	for id, s := range h.sessions {
		if !s.ExpiresAt.After(now) || !s.LastSeenAt.Add(adminSessionIdleTTL).After(now) {
			delete(h.sessions, id)
		}
	}
	h.sessions[sid] = &adminSession{ID: sid, Username: h.Cfg.Admin.Username, CSRF: csrf, ExpiresAt: now.Add(adminSessionTTL), LastSeenAt: now}
	h.mu.Unlock()
	h.setAdminCookie(w, sid)
	h.audit(r.Context(), "", "admin.login", "info", "administrator signed in", nil)
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"username": h.Cfg.Admin.Username, "csrf_token": csrf})
}

// Logout handles POST /api/v1/admin/logout.
func (h *Handler) Logout(w http.ResponseWriter, r *http.Request, s *adminSession) {
	h.mu.Lock()
	delete(h.sessions, s.ID)
	h.mu.Unlock()
	h.clearAdminCookie(w)
	h.audit(r.Context(), "", "admin.logout", "info", "administrator signed out", nil)
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// Me handles GET /api/v1/admin/me.
func (h *Handler) Me(w http.ResponseWriter, r *http.Request, s *adminSession) {
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"username": s.Username, "csrf_token": s.CSRF, "version": h.Version,
		"environment": h.Cfg.Env, "base_url": h.Cfg.BaseURL,
	})
}

// ChangePassword handles POST /api/v1/admin/password.
func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request, s *adminSession) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := middleware.DecodeJSON(r, maxLoginBody, &req); err != nil {
		if errors.Is(err, middleware.ErrBodyTooLarge) {
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
			return
		}
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	hash, err := h.effectivePasswordHash(r.Context())
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if !token.VerifyPassword(hash, req.CurrentPassword) {
		middleware.WriteError(w, http.StatusUnauthorized, "invalid_credentials", "current password is incorrect")
		return
	}
	if req.NewPassword == req.CurrentPassword {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "new password must differ from the current password")
		return
	}
	if err := token.ValidatePassword(req.NewPassword, s.Username); err != nil {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "new "+err.Error())
		return
	}
	newHash, err := token.HashPassword(req.NewPassword)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if err := h.Store.SetMeta(r.Context(), metaAdminHash, newHash); err != nil {
		h.Log.Error("admin password update failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.mu.Lock()
	h.passwordSrc = "database"
	for id := range h.sessions {
		if id != s.ID {
			delete(h.sessions, id)
		}
	}
	h.mu.Unlock()
	h.audit(r.Context(), "", "admin.password_changed", "warn", "administrator password changed", nil)
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}
