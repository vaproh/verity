package public

import (
	"encoding/csv"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/ratelimit"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

const shareLinkPerMinute = 60

func (h *Handler) shareLimiter() *ratelimit.Limiter {
	h.shareMu.Lock()
	defer h.shareMu.Unlock()
	if h.shareRL == nil {
		h.shareRL = ratelimit.NewLimiter()
	}
	return h.shareRL
}

// EdgeKeys handles GET /api/v1/edge/keys, publishing the ML-DSA-65 public key
// used to verify edge verification tokens.
func (h *Handler) EdgeKeys(w http.ResponseWriter, r *http.Request) {
	signer, err := h.Engine.EdgeSigner(r.Context())
	if err != nil {
		h.Log.Error("edge signer unavailable", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=300")
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"alg": "ML-DSA-65", "public_key": signer.PublicKey(),
	})
}

// Share serves GET /share/{token}: an unauthenticated, expiring, read-only
// snapshot of analytics or audit data for the linked site.
func (h *Handler) Share(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	rawToken := r.PathValue("token")
	if rawToken == "" || len(rawToken) > 256 {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "share link not found or expired")
		return
	}
	now := time.Now().UTC()
	ipKey := h.IP.Resolve(r)
	if h.Engine != nil {
		ipKey = h.Engine.HashIP(ipKey)
	}
	if ok, retry := h.shareLimiter().Allow("share:"+ipKey, shareLinkPerMinute, now); !ok {
		secs := int(retry.Seconds() + 0.999)
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		middleware.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	link, err := h.Store.GetShareLinkByHash(r.Context(), token.Hash(rawToken))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "share link not found or expired")
			return
		}
		h.Log.Error("share link lookup failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if !link.ExpiresAt.After(now) {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "share link not found or expired")
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "csv" {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "format must be json or csv")
		return
	}
	switch link.Scope {
	case "analytics":
		from := now.Add(-24 * time.Hour)
		a, aerr := h.Store.Analytics(r.Context(), link.SiteID, from.UnixMilli(), now.UnixMilli(), "hour")
		if aerr != nil {
			h.Log.Error("share analytics failed", "error", aerr)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		a.Range, a.Interval = "24h", "hour"
		if format == "csv" {
			rows := make([][]string, 0, len(a.Series))
			for _, p := range a.Series {
				rows = append(rows, []string{
					time.UnixMilli(p.T).UTC().Format(time.RFC3339),
					strconv.Itoa(p.Requests), strconv.Itoa(p.Verified), strconv.Itoa(p.Failed),
					strconv.Itoa(p.Blocked), strconv.Itoa(p.RateLimited),
				})
			}
			writePublicCSV(w, "analytics.csv", []string{"bucket", "requests", "verified", "failed", "blocked", "rate_limited"}, rows)
			return
		}
		middleware.WriteJSON(w, http.StatusOK, map[string]any{
			"scope": "analytics", "site_id": link.SiteID, "expires_at": link.ExpiresAt,
			"generated_at": now, "analytics": a,
		})
	case "audit":
		events, lerr := h.Store.ListAudit(r.Context(), link.SiteID, "", 200)
		if lerr != nil {
			h.Log.Error("share audit failed", "error", lerr)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		if format == "csv" {
			rows := make([][]string, 0, len(events))
			for _, e := range events {
				rows = append(rows, []string{
					strconv.FormatInt(e.ID, 10), e.TS.UTC().Format(time.RFC3339Nano), e.SiteID,
					e.Actor, e.Event, e.Level, e.Message, string(e.Data),
				})
			}
			writePublicCSV(w, "audit.csv", []string{"id", "ts", "site_id", "actor", "event", "level", "message", "data"}, rows)
			return
		}
		middleware.WriteJSON(w, http.StatusOK, map[string]any{
			"scope": "audit", "site_id": link.SiteID, "expires_at": link.ExpiresAt,
			"generated_at": now, "audit": events,
		})
	default:
		middleware.WriteError(w, http.StatusNotFound, "not_found", "share link not found or expired")
	}
}

func writePublicCSV(w http.ResponseWriter, filename string, header []string, rows [][]string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	cw := csv.NewWriter(w)
	_ = cw.Write(header)
	for _, row := range rows {
		_ = cw.Write(row)
	}
	cw.Flush()
}
