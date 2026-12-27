package public

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

const (
	maxFormBody     = 64 << 10
	maxFormResponse = 64 << 10
	formProxyRate   = 0.5 // 30 requests/minute refill per IP+site
	formProxyBurst  = 10
)

type bucketState struct {
	tokens float64
	last   time.Time
}

type tokenBucket struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*bucketState
	calls   int
}

func newTokenBucket(ratePerSecond, burst float64) *tokenBucket {
	return &tokenBucket{rate: ratePerSecond, burst: burst, buckets: make(map[string]*bucketState)}
}

// Allow consumes one token for key if available.
func (b *tokenBucket) Allow(key string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if b.calls%2048 == 0 {
		for k, st := range b.buckets {
			if now.Sub(st.last) > 10*time.Minute {
				delete(b.buckets, k)
			}
		}
	}
	st := b.buckets[key]
	if st == nil {
		st = &bucketState{tokens: b.burst, last: now}
		b.buckets[key] = st
	}
	if elapsed := now.Sub(st.last).Seconds(); elapsed > 0 {
		st.tokens += elapsed * b.rate
		if st.tokens > b.burst {
			st.tokens = b.burst
		}
		st.last = now
	}
	if st.tokens < 1 {
		return false
	}
	st.tokens--
	return true
}

func (h *Handler) ensureForm() (*tokenBucket, *http.Client) {
	h.formMu.Lock()
	defer h.formMu.Unlock()
	if h.formRL == nil {
		h.formRL = newTokenBucket(formProxyRate, formProxyBurst)
	}
	if h.formHTTP == nil {
		h.formHTTP = middleware.NewSafeHTTPClient()
	}
	return h.formRL, h.formHTTP
}

func parseFormBody(w http.ResponseWriter, r *http.Request) (url.Values, int, string) {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	switch ct {
	case "application/x-www-form-urlencoded":
		limited := http.MaxBytesReader(w, r.Body, maxFormBody)
		raw, err := io.ReadAll(limited)
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return nil, http.StatusRequestEntityTooLarge, "payload_too_large"
			}
			return nil, http.StatusBadRequest, "invalid_request"
		}
		vals, perr := url.ParseQuery(string(raw))
		if perr != nil {
			return nil, http.StatusBadRequest, "invalid_request"
		}
		return vals, 0, ""
	case "multipart/form-data":
		r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
		if err := r.ParseMultipartForm(maxFormBody); err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				return nil, http.StatusRequestEntityTooLarge, "payload_too_large"
			}
			return nil, http.StatusBadRequest, "invalid_request"
		}
		if r.MultipartForm != nil {
			defer r.MultipartForm.RemoveAll()
		}
		vals := url.Values{}
		if r.MultipartForm != nil {
			for k, v := range r.MultipartForm.Value {
				vals[k] = append([]string(nil), v...)
			}
		}
		return vals, 0, ""
	default:
		return nil, http.StatusUnsupportedMediaType, "unsupported_media_type"
	}
}

// FormSubmit handles POST /api/v1/form/{key}: validates the site origin and a
// single-use Verity token, strips proxy control fields and forwards the form
// fields to the admin-configured HTTPS destination with an HMAC signature.
func (h *Handler) FormSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	key := r.PathValue("key")
	if len(key) > 128 || !strings.HasPrefix(key, "pub_") {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return
	}
	ctx := r.Context()
	site, cfg, err := h.Store.FindSiteByPublicKey(ctx, key)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return
		}
		h.Log.Error("form site lookup failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if site.Internal {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return
	}
	origin := r.Header.Get("Origin")
	if !middleware.OriginAllowed(cfg.Origins, origin) {
		middleware.WriteError(w, http.StatusForbidden, "origin_not_allowed", "origin is not allowed for this site")
		return
	}
	normalizedOrigin := middleware.NormalizeOrigin(origin)
	w.Header().Set("Access-Control-Allow-Origin", normalizedOrigin)
	dest, err := h.Store.GetFormDestination(ctx, site.ID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "form_proxy_not_configured", "form proxy is not configured for this site")
			return
		}
		h.Log.Error("form destination lookup failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	destURL, verr := middleware.ValidatePublicHTTPSURL(dest.DestURL)
	if verr != nil {
		h.Log.Warn("form proxy destination rejected", "site_id", site.ID, "error", verr)
		middleware.WriteError(w, http.StatusBadGateway, "form_proxy_misconfigured", "form destination is not allowed")
		return
	}
	if len(dest.Allowlist) > 0 {
		host := strings.ToLower(destURL.Hostname())
		listed := false
		for _, allowed := range dest.Allowlist {
			if strings.EqualFold(allowed, host) {
				listed = true
				break
			}
		}
		if !listed {
			h.Log.Warn("form proxy destination not in allowlist", "site_id", site.ID)
			middleware.WriteError(w, http.StatusBadGateway, "form_proxy_misconfigured", "form destination is not allowed")
			return
		}
	}
	bucket, client := h.ensureForm()
	ip := h.IP.Resolve(r)
	ipHash := ""
	if h.Engine != nil {
		ipHash = h.Engine.HashIP(ip)
	}
	if !bucket.Allow(site.ID+":"+ipHash, time.Now().UTC()) {
		w.Header().Set("Retry-After", "60")
		middleware.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many form submissions")
		return
	}
	vals, status, code := parseFormBody(w, r)
	if status != 0 {
		message := "invalid form body"
		if code == "payload_too_large" {
			message = "request body too large"
		} else if code == "unsupported_media_type" {
			message = "expected application/x-www-form-urlencoded or multipart/form-data"
		}
		middleware.WriteError(w, status, code, message)
		return
	}
	rawToken := vals.Get("verity_token")
	if rawToken == "" || len(rawToken) > 256 {
		middleware.WriteError(w, http.StatusBadRequest, "missing_token", "verity_token field is required")
		return
	}
	expectedAction := strings.TrimSpace(vals.Get("verity_action"))
	if expectedAction == "" {
		expectedAction = "form"
	}
	if !siteVerifyActionRe.MatchString(expectedAction) {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid verity_action")
		return
	}
	now := time.Now().UTC()
	res, cerr := h.Store.ConsumeToken(ctx, token.Hash(rawToken), site.ID, now, ipHash)
	if cerr != nil {
		h.Log.Error("form token consume failed", "error", cerr)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	switch res.Status {
	case storage.ConsumeOK:
		if res.Token == nil {
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		if res.Token.Action != expectedAction {
			h.insertFormAudit(ctx, site.ID, now, "form.action_mismatch", "warn", "form token action mismatch", map[string]any{
				"token_id": res.Token.ID, "expected": expectedAction, "actual": res.Token.Action,
			})
			middleware.WriteError(w, http.StatusForbidden, "action_mismatch", "verification token action mismatch")
			return
		}
		if h.Engine != nil && !h.Engine.VerifyTokenIP(res.Token, ip) {
			h.insertFormAudit(ctx, site.ID, now, "form.ip_mismatch", "warn", "form token remote IP mismatch", map[string]any{
				"token_id": res.Token.ID,
			})
			middleware.WriteError(w, http.StatusForbidden, "ip_mismatch", "verification token remote IP mismatch")
			return
		}
	case storage.ConsumeAlreadyUsed:
		middleware.WriteError(w, http.StatusForbidden, "token_used", "verification token already used")
		return
	case storage.ConsumeExpired:
		middleware.WriteError(w, http.StatusForbidden, "token_expired", "verification token expired")
		return
	default:
		middleware.WriteError(w, http.StatusForbidden, "invalid_token", "invalid verification token")
		return
	}

	vals.Del("verity_token")
	vals.Del("verity_action")
	body := vals.Encode()
	ts := now.Unix()
	tsStr := strconv.FormatInt(ts, 10)
	sig := pq.MAC([]byte(dest.ForwardSecret), tsStr+"."+body)
	freq, err := http.NewRequestWithContext(ctx, http.MethodPost, dest.DestURL, strings.NewReader(body))
	if err != nil {
		middleware.WriteError(w, http.StatusBadGateway, "form_proxy_misconfigured", "form destination is not valid")
		return
	}
	freq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	freq.Header.Set("User-Agent", "Verity-FormProxy/1")
	freq.Header.Set("X-Verity-Forward-Sig", "t="+tsStr+",v1="+sig)
	resp, derr := client.Do(freq)
	if derr != nil {
		h.Log.Warn("form proxy forward failed", "site_id", site.ID, "error", derr)
		middleware.WriteError(w, http.StatusBadGateway, "upstream_unreachable", "form destination could not be reached")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		middleware.WriteError(w, http.StatusBadGateway, "upstream_error", "form destination returned a redirect")
		return
	}
	respBody, rerr := io.ReadAll(io.LimitReader(resp.Body, maxFormResponse))
	if rerr != nil {
		middleware.WriteError(w, http.StatusBadGateway, "upstream_error", "form destination response could not be read")
		return
	}
	h.insertFormAudit(ctx, site.ID, now, "form.forwarded", "info", "form submission forwarded", map[string]any{
		"status": resp.StatusCode, "action": expectedAction, "dest_host": strings.ToLower(destURL.Hostname()),
	})
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (h *Handler) insertFormAudit(ctx context.Context, siteID string, now time.Time, event, level, message string, data map[string]any) {
	raw, err := json.Marshal(data)
	if err != nil {
		raw = []byte("{}")
	}
	entry := &domain.AuditLog{
		TS: now, SiteID: siteID, Actor: "system", Event: event, Level: level, Message: message, Data: json.RawMessage(raw),
	}
	if err := h.Store.InsertAudit(ctx, entry); err != nil {
		h.Log.Warn("audit insert failed", "event", event, "error", err)
	}
}
