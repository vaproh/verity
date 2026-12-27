// Package public implements Verity's public HTTP API: health, site config,
// challenge creation/verification, siteverify, asset images and widget assets.
package public

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/assets"
	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/engine"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/ratelimit"
	"github.com/vaproh/verity/internal/storage"
)

const (
	maxSiteVerifyBody = 64 << 10
	maxVerifyBody     = 64 << 10
)

var (
	challengeIDRe      = regexp.MustCompile(`^chl_[A-Za-z0-9_-]{16,48}$`)
	assetIDRe          = regexp.MustCompile(`^ast_[A-Za-z0-9_-]{8,48}$`)
	siteVerifyActionRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

// Handler serves the public API.
type Handler struct {
	Cfg                *config.Config
	Store              storage.Store
	Engine             *engine.Engine
	Assets             *assets.Service
	IP                 *middleware.ClientIP
	Log                *slog.Logger
	WidgetJSBytes      []byte
	WidgetJSGzipBytes  []byte
	WidgetJSEtag       string
	WidgetCSSBytes     []byte
	WidgetCSSGzipBytes []byte
	WidgetCSSEtag      string
	WidgetPQBytes      []byte
	WidgetPQGzipBytes  []byte
	WidgetPQEtag       string

	arenaMu    sync.Mutex
	arenaCache *storage.ArenaStats
	arenaAt    time.Time

	shareMu sync.Mutex
	shareRL *ratelimit.Limiter

	formMu   sync.Mutex
	formRL   *tokenBucket
	formHTTP *http.Client
}

// --- health ---

type healthResponse struct {
	Status string `json:"status"`
}

// Health is a minimal liveness/readiness probe: it reports only status so
// public endpoints do not disclose the exact version, server time or internals.
func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	w.Header().Set("Cache-Control", "no-store")
	if err := h.Store.Ping(ctx); err != nil {
		middleware.WriteJSON(w, http.StatusServiceUnavailable, healthResponse{Status: "error"})
		return
	}
	middleware.WriteJSON(w, http.StatusOK, healthResponse{Status: "ok"})
}

// HealthLive is the dependency-free liveness probe.
func (h *Handler) HealthLive(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	middleware.WriteJSON(w, http.StatusOK, healthResponse{Status: "ok"})
}

// HealthReady checks datastore connectivity for readiness probes.
func (h *Handler) HealthReady(w http.ResponseWriter, r *http.Request) {
	h.Health(w, r)
}

// SecurityTxt serves RFC 9116 security contact information.
func (h *Handler) SecurityTxt(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	expires := time.Now().UTC().AddDate(1, 0, 0).Format(time.RFC3339)
	_, _ = io.WriteString(w, "Contact: https://github.com/vaproh/verity/security/advisories/new\n"+
		"Expires: "+expires+"\n"+
		"Preferred-Languages: en\n"+
		"Canonical: https://vaproh.github.io/verity/docs/SECURITY/\n")
}

// --- site config ---

type publicChallenges struct {
	Interactive      []string `json:"interactive"`
	AudioAvailable   bool     `json:"audio_available"`
	AudioAlternative bool     `json:"audio_alternative"`
	PoWDifficulty    int      `json:"pow_difficulty"`
}

type siteConfigResponse struct {
	SiteKey    string              `json:"sitekey"`
	Widget     domain.WidgetConfig `json:"widget"`
	Challenges publicChallenges    `json:"challenges"`
	StorageTag string              `json:"storage_tag"`
}

// SiteConfig returns the public widget configuration for a site key.
func (h *Handler) SiteConfig(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if len(key) > 128 || !strings.HasPrefix(key, "pub_") {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return
	}
	_, cfg, err := h.Store.FindSiteByPublicKey(r.Context(), key)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return
		}
		h.Log.Error("site config lookup failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	interactive := cfg.Challenge.InteractiveOrder
	if interactive == nil {
		interactive = []string{}
	}
	storageTag := ""
	if h.Engine != nil {
		storageTag = h.Engine.StorageTag()
	}
	resp := siteConfigResponse{
		SiteKey: key,
		Widget:  cfg.Widget,
		Challenges: publicChallenges{
			Interactive:      interactive,
			AudioAvailable:   true,
			AudioAlternative: cfg.Challenge.AudioAlternative,
			PoWDifficulty:    cfg.Challenge.PoW.Difficulty,
		},
		StorageTag: storageTag,
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=60")
	middleware.WriteJSON(w, http.StatusOK, resp)
}

// --- challenge creation ---

type browserBody struct {
	JS        *bool `json:"js"`
	WebCrypto *bool `json:"webcrypto"`
	Worker    *bool `json:"worker"`
	InitMS    int   `json:"init_ms"`
}

type createBody struct {
	SiteKey       string         `json:"sitekey"`
	Action        string         `json:"action"`
	Hostname      string         `json:"hostname"`
	PreferredType string         `json:"preferred_type"`
	Session       string         `json:"session"`
	ClientID      string         `json:"client_id"`
	Ticket        string         `json:"ticket"`
	TicketNonce   string         `json:"ticket_nonce"`
	Fingerprint   map[string]any `json:"fingerprint"`
	Browser       *browserBody   `json:"browser"`
}

type challengeEnvelope struct {
	Status    string                  `json:"status"`
	Session   string                  `json:"session,omitempty"`
	Challenge *domain.PublicChallenge `json:"challenge,omitempty"`
}

type verifiedEnvelope struct {
	Status    string `json:"status"`
	Session   string `json:"session,omitempty"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expires_at"`
	ExpiresIn int    `json:"expires_in"`
}

type failedEnvelope struct {
	Status       string `json:"status"`
	AttemptsLeft int    `json:"attempts_left"`
}

// CreateChallenge handles POST /api/v1/challenges.
func (h *Handler) CreateChallenge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ip := h.IP.Resolve(r)
	origin := r.Header.Get("Origin")

	var body createBody
	if err := middleware.DecodeJSON(r, h.Cfg.Limits.MaxBodyBytes, &body); err != nil {
		if errors.Is(err, middleware.ErrBodyTooLarge) {
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
			return
		}
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	// CORS headers depend on the site's origin allowlist; a failed lookup is
	// reported by the engine with a proper error.
	var origins []string
	if len(body.SiteKey) <= 128 && body.SiteKey != "" {
		if _, cfg, err := h.Store.FindSiteByPublicKey(r.Context(), body.SiteKey); err == nil {
			origins = cfg.Origins
		}
	}
	if !h.applyCORS(w, origin, origins) {
		middleware.WriteError(w, http.StatusForbidden, "origin_not_allowed", "origin is not allowed for this site")
		return
	}

	token := sessionFromRequest(r, body.Session)
	browser := domain.BrowserReport{}
	if body.Browser != nil {
		browser.Present = true
		if body.Browser.JS != nil {
			browser.JS = *body.Browser.JS
		}
		if body.Browser.WebCrypto != nil {
			browser.WebCrypto = *body.Browser.WebCrypto
		}
		if body.Browser.Worker != nil {
			browser.Worker = *body.Browser.Worker
		}
		browser.InitMS = body.Browser.InitMS
		if browser.InitMS < 0 {
			browser.InitMS = 0
		}
		if browser.InitMS > 600000 {
			browser.InitMS = 600000
		}
	}

	resp, err := h.Engine.CreateChallenge(r.Context(), engine.CreateRequest{
		SiteKey:       body.SiteKey,
		Action:        body.Action,
		Hostname:      body.Hostname,
		PreferredType: body.PreferredType,
		Browser:       browser,
		SessionToken:  token,
		ClientID:      body.ClientID,
		Ticket:        body.Ticket,
		TicketNonce:   body.TicketNonce,
		Fingerprint:   body.Fingerprint,
		HTTP: engine.HTTPMeta{
			UserAgent: r.UserAgent(),
			Header:    r.Header.Clone(),
			IP:        ip,
			Host:      r.Host,
			Scheme:    h.IP.Scheme(r),
			Origin:    origin,
		},
	})
	if err != nil {
		if tr, ok := engine.AsTicketRequired(err); ok {
			middleware.WriteJSON(w, http.StatusForbidden, map[string]any{
				"error":     map[string]any{"code": engine.CodeTicketRequired, "message": "verification ticket required"},
				"ticket":    tr.Ticket,
				"client_id": tr.ClientID,
			})
			return
		}
		h.writeEngineError(w, err)
		return
	}
	if resp.Status == "verified" {
		middleware.WriteJSON(w, http.StatusOK, verifiedEnvelope{
			Status: "verified", Session: resp.SessionToken, Token: resp.Token,
			ExpiresAt: resp.ExpiresAt.Unix(), ExpiresIn: expiresIn(resp.ExpiresAt),
		})
		return
	}
	middleware.WriteJSON(w, http.StatusOK, challengeEnvelope{
		Status: "challenge", Session: resp.SessionToken, Challenge: resp.Challenge,
	})
}

// --- challenge verification ---

type verifyBody struct {
	Answer   json.RawMessage `json:"answer"`
	Session  string          `json:"session"`
	ClientID string          `json:"client_id"`
}

// VerifyChallenge handles POST /api/v1/challenges/{id}/verify.
func (h *Handler) VerifyChallenge(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.PathValue("id")
	origin := r.Header.Get("Origin")

	var body verifyBody
	if err := middleware.DecodeJSON(r, maxVerifyBody, &body); err != nil {
		if errors.Is(err, middleware.ErrBodyTooLarge) {
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
			return
		}
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	// CORS for this challenge's site, when the challenge exists.
	if challengeIDRe.MatchString(id) {
		if ch, err := h.Store.GetChallenge(r.Context(), id); err == nil {
			var origins []string
			if _, cfg, cerr := h.Store.GetSiteWithConfig(r.Context(), ch.SiteID); cerr == nil {
				origins = cfg.Origins
			}
			if !h.applyCORS(w, origin, origins) {
				middleware.WriteError(w, http.StatusForbidden, "origin_not_allowed", "origin is not allowed for this site")
				return
			}
		}
	}
	if !challengeIDRe.MatchString(id) {
		middleware.WriteError(w, http.StatusNotFound, engine.CodeChallengeNotFound, "challenge not found")
		return
	}

	token := sessionFromRequest(r, body.Session)
	resp, err := h.Engine.VerifyChallenge(r.Context(), engine.VerifyRequest{
		ChallengeID:  id,
		SessionToken: token,
		Answer:       body.Answer,
		IP:           h.IP.Resolve(r),
		ClientID:     body.ClientID,
	})
	if err != nil {
		h.writeEngineError(w, err)
		return
	}
	if resp.Status == "verified" {
		middleware.WriteJSON(w, http.StatusOK, verifiedEnvelope{
			Status: "verified", Token: resp.Token, ExpiresAt: resp.ExpiresAt.Unix(), ExpiresIn: expiresIn(resp.ExpiresAt),
		})
		return
	}
	middleware.WriteJSON(w, http.StatusOK, failedEnvelope{Status: "failed", AttemptsLeft: resp.AttemptsLeft})
}

// --- siteverify ---

// SiteVerify handles POST /api/v1/siteverify (JSON or form encoded).
func (h *Handler) SiteVerify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	limited := http.MaxBytesReader(w, r.Body, maxSiteVerifyBody)
	raw, err := io.ReadAll(limited)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
			return
		}
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "could not read request body")
		return
	}
	var secret, response, action, remoteIP string
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct == "application/json" {
		var body struct {
			Secret   string `json:"secret"`
			Response string `json:"response"`
			RemoteIP string `json:"remoteip"`
			Action   string `json:"action"`
		}
		if err := json.Unmarshal(raw, &body); err != nil {
			middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}
		secret, response, action, remoteIP = body.Secret, body.Response, body.Action, body.RemoteIP
	} else {
		values, perr := url.ParseQuery(string(raw))
		if perr != nil && len(raw) > 0 {
			middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
			return
		}
		secret, response = values.Get("secret"), values.Get("response")
		action, remoteIP = values.Get("action"), values.Get("remoteip")
	}
	if len(action) > 64 || (action != "" && !siteVerifyActionRe.MatchString(action)) {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid action")
		return
	}
	if len(remoteIP) > 64 {
		remoteIP = ""
	}
	if remoteIP == "" {
		remoteIP = h.IP.Resolve(r)
	} else if net.ParseIP(strings.TrimSpace(remoteIP)) == nil {
		remoteIP = ""
	}
	if len(secret) > 256 || len(response) > 256 {
		// Oversized inputs are treated as invalid credentials, not as errors.
		if len(secret) > 256 {
			secret = ""
		}
		if len(response) > 256 {
			response = ""
		}
	}

	resp, serr := h.Engine.SiteVerify(r.Context(), engine.SiteVerifyRequest{
		Secret:         secret,
		Response:       response,
		RemoteIP:       remoteIP,
		ExpectedAction: action,
	})
	if serr != nil {
		h.writeEngineError(w, serr)
		return
	}
	middleware.WriteJSON(w, http.StatusOK, resp)
}

// --- assets ---

// AssetImage serves asset bytes by ID.
func (h *Handler) AssetImage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if strings.HasPrefix(id, "alt_") {
		resolved, ok := h.Engine.ResolveAssetAlias(id)
		if !ok {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "asset not found")
			return
		}
		id = resolved
	}
	if !assetIDRe.MatchString(id) {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	asset, err := h.Store.GetAsset(r.Context(), id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "asset not found")
			return
		}
		h.Log.Error("asset lookup failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	data, err := h.Assets.Read(asset)
	if err != nil {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	etag := asset.Digest
	if etag == "" {
		sum := pq.HashBytes(data)
		etag = hex.EncodeToString(sum)
	}
	etag = `"` + etag + `"`
	hdr := w.Header()
	hdr.Set("Content-Type", asset.MIME)
	hdr.Set("ETag", etag)
	hdr.Set("Cache-Control", "public, max-age=31536000, immutable")
	hdr.Set("Access-Control-Allow-Origin", "*")
	hdr.Set("Content-Length", strconv.Itoa(len(data)))
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

// --- widget assets ---

// WidgetJS serves the embeddable widget runtime.
func (h *Handler) WidgetJS(w http.ResponseWriter, r *http.Request) {
	serveAsset(w, r, "text/javascript; charset=utf-8", h.WidgetJSEtag, h.WidgetJSBytes, h.WidgetJSGzipBytes, "public, max-age=600")
}

// WidgetCSS serves the optional standalone host stylesheet.
func (h *Handler) WidgetCSS(w http.ResponseWriter, r *http.Request) {
	serveAsset(w, r, "text/css; charset=utf-8", h.WidgetCSSEtag, h.WidgetCSSBytes, h.WidgetCSSGzipBytes, "public, max-age=600")
}

// WidgetPQ serves the lazy-loaded Argon2id proof-of-work WASM module.
func (h *Handler) WidgetPQ(w http.ResponseWriter, r *http.Request) {
	serveAsset(w, r, "application/wasm", h.WidgetPQEtag, h.WidgetPQBytes, h.WidgetPQGzipBytes, "public, max-age=86400")
}

func serveAsset(w http.ResponseWriter, r *http.Request, contentType, etag string, raw, gz []byte, cacheControl string) {
	hdr := w.Header()
	hdr.Set("Access-Control-Allow-Origin", "*")
	hdr.Set("Vary", "Accept-Encoding")
	hdr.Set("Cache-Control", cacheControl)
	if etag != "" {
		hdr.Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	hdr.Set("Content-Type", contentType)
	body := raw
	if len(gz) > 0 && acceptsGzip(r.Header.Get("Accept-Encoding")) {
		hdr.Set("Content-Encoding", "gzip")
		body = gz
	}
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// acceptsGzip reports whether Accept-Encoding permits a gzip response,
// honouring q=0 (e.g. "gzip;q=0" or an explicit wildcard refusal).
func acceptsGzip(header string) bool {
	for _, part := range strings.Split(header, ",") {
		token, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		token = strings.ToLower(strings.TrimSpace(token))
		if token != "gzip" && token != "*" {
			continue
		}
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = f
				}
			}
		}
		if q > 0 {
			return true
		}
	}
	return false
}

// Preflight answers CORS preflight requests for the public widget API paths.
// Server-to-server /api/v1/siteverify is deliberately excluded from CORS. The
// actual request enforces the per-site origin allowlist and applies the same rules.
// Public endpoints do not use cookies or HTTP credentials: the widget sends
// its opaque session token in the request body/header, so no credentialed CORS
// access is ever granted.
func (h *Handler) Preflight(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	hdr := w.Header()
	hdr.Add("Vary", "Origin")
	if origin != "" && middleware.NormalizeOrigin(origin) != "" {
		hdr.Set("Access-Control-Allow-Origin", origin)
		hdr.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		hdr.Set("Access-Control-Allow-Headers", "Content-Type, X-Verity-Session")
		hdr.Set("Access-Control-Max-Age", "600")
	}
	w.WriteHeader(http.StatusNoContent)
}

// NotFound is the JSON fallback for unknown API routes.
func (h *Handler) NotFound(w http.ResponseWriter, r *http.Request) {
	middleware.WriteError(w, http.StatusNotFound, "not_found", "endpoint not found")
}

// --- helpers ---

// sessionFromRequest extracts the opaque widget session token from the
// X-Verity-Session header or the JSON body. No cookie is involved.
func sessionFromRequest(r *http.Request, bodySession string) (token string) {
	token = r.Header.Get("X-Verity-Session")
	if token == "" {
		token = bodySession
	}
	// Bound the length to keep hashing cheap on hostile input.
	if len(token) > 512 {
		token = token[:512]
	}
	return token
}

// applyCORS writes CORS response headers when the request origin is allowed.
// It returns false when the origin is not allowed. Credentials mode is never
// allowed: responses are readable by scripts, but browsers never attach or
// store cookies for these requests.
func (h *Handler) applyCORS(w http.ResponseWriter, origin string, allowlist []string) bool {
	if origin == "" {
		return true
	}
	if !middleware.OriginAllowed(allowlist, origin) {
		return false
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Add("Vary", "Origin")
	return true
}

func (h *Handler) writeEngineError(w http.ResponseWriter, err error) {
	if e, ok := engine.AsError(err); ok {
		if e.RetryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(e.RetryAfter))
		}
		middleware.WriteError(w, e.Status, e.Code, e.Message)
		return
	}
	h.Log.Error("unhandled engine error", "error", err)
	middleware.WriteError(w, http.StatusInternalServerError, engine.CodeInternal, "internal error")
}

func expiresIn(t time.Time) int {
	secs := int(time.Until(t).Seconds())
	if secs < 0 {
		secs = 0
	}
	return secs
}
