package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

// Analytics handles GET /api/v1/admin/analytics.
func (h *Handler) Analytics(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	q := r.URL.Query()
	siteID := strings.TrimSpace(q.Get("site_id"))
	if siteID == "all" {
		siteID = ""
	}
	rng := strings.TrimSpace(q.Get("range"))
	if rng == "" {
		rng = "24h"
	}
	now := h.now().UTC()
	var from time.Time
	var interval string
	switch rng {
	case "24h":
		from = now.Add(-24 * time.Hour)
		interval = "hour"
	case "7d":
		from = now.Add(-7 * 24 * time.Hour)
		interval = "day"
	case "30d":
		from = now.Add(-30 * 24 * time.Hour)
		interval = "day"
	default:
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "range must be 24h, 7d or 30d")
		return
	}
	ctx := r.Context()
	if siteID != "" {
		site, err := h.Store.GetSite(ctx, siteID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
				return
			}
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		if site.Internal {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return
		}
	}
	a, err := h.Store.Analytics(ctx, siteID, from.UnixMilli(), now.UnixMilli(), interval)
	if err != nil {
		h.Log.Error("analytics failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	a.Range = rng
	a.Interval = interval
	if a.Series == nil {
		a.Series = []domain.AnalyticsPoint{}
	}
	if a.ChallengeTypes == nil {
		a.ChallengeTypes = []domain.ChallengeTypeStat{}
	}
	if a.RiskBands == nil {
		a.RiskBands = []domain.RiskBandStat{}
	}
	if a.TopActions == nil {
		a.TopActions = []domain.ActionStat{}
	}
	middleware.WriteJSON(w, http.StatusOK, a)
}

// RiskDecisions handles GET /api/v1/admin/risk/decisions.
func (h *Handler) RiskDecisions(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	q := r.URL.Query()
	siteID := strings.TrimSpace(q.Get("site_id"))
	if siteID == "all" {
		siteID = ""
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 25
	}
	if limit > 200 {
		limit = 200
	}
	if siteID != "" {
		site, err := h.Store.GetSite(r.Context(), siteID)
		if err != nil {
			if errors.Is(err, storage.ErrNotFound) {
				middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
				return
			}
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		if site.Internal {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return
		}
	}
	list, err := h.Store.RiskDecisions(r.Context(), siteID, limit)
	if err != nil {
		h.Log.Error("risk decisions failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if list == nil {
		list = []domain.RiskDecision{}
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"decisions": list})
}

type postureRateLimits struct {
	ChallengePerMinuteIP      int `json:"challenge_per_minute_ip"`
	ChallengePerMinuteSession int `json:"challenge_per_minute_session"`
	VerifyPerMinuteSession    int `json:"verify_per_minute_session"`
	VerifyPerMinuteIP         int `json:"verify_per_minute_ip"`
	SiteVerifyPerMinute       int `json:"siteverify_per_minute"`
	AdminLoginPerMinute       int `json:"admin_login_per_minute"`
}

type securityPosture struct {
	Environment           string            `json:"environment"`
	BaseURL               string            `json:"base_url"`
	TLSMode               string            `json:"tls_mode"`
	HTTPS                 bool              `json:"https"`
	AdminUsername         string            `json:"admin_username"`
	AdminPasswordSource   string            `json:"admin_password_source"`
	TokenTTLSeconds       int               `json:"token_ttl_seconds"`
	SessionTTLSeconds     int               `json:"session_ttl_seconds"`
	TrustedProxies        int               `json:"trusted_proxies"`
	CookieSecure          bool              `json:"cookie_secure"`
	CookieSameSite        string            `json:"cookie_samesite"`
	RateLimits            postureRateLimits `json:"rate_limits"`
	AuditRetentionDays    int               `json:"audit_retention_days"`
	IPAnonymization       bool              `json:"ip_anonymization"`
	Version               string            `json:"version"`
	NetworkFeeds          int               `json:"network_feeds"`
	LoginChallengeEnabled bool              `json:"login_challenge_enabled"`
}

// Security handles GET /api/v1/admin/security.
func (h *Handler) Security(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	ctx := r.Context()
	// Refresh the password source in case it changed since startup.
	src := "config"
	if _, err := h.Store.GetMeta(ctx, metaAdminHash); err == nil {
		src = "database"
	}
	audit, err := h.Store.ListAudit(ctx, "", "", 100)
	if err != nil {
		h.Log.Error("list audit failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if audit == nil {
		audit = []domain.AuditLog{}
	}
	loginChallenge, err := h.loginChallengeFlag(ctx)
	if err != nil {
		h.Log.Error("login challenge flag lookup failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	retentionDays := h.Cfg.Retention.AuditDays
	if v, verr := h.Store.GetMeta(ctx, metaRetentionDays); verr == nil {
		if n, perr := strconv.Atoi(v); perr == nil && n >= 1 && n <= 3650 {
			retentionDays = n
		}
	}
	ipAnon := true
	if v, verr := h.Store.GetMeta(ctx, metaIPAnonymization); verr == nil {
		ipAnon = v != "0"
	}
	posture := securityPosture{
		Environment: h.Cfg.Env, BaseURL: h.Cfg.BaseURL, TLSMode: h.Cfg.TLS.Mode, HTTPS: h.Cfg.IsHTTPS(),
		AdminUsername: h.Cfg.Admin.Username, AdminPasswordSource: src,
		TokenTTLSeconds: h.Cfg.Tokens.ExpirationSeconds, SessionTTLSeconds: h.Cfg.Sessions.ExpirationSeconds,
		TrustedProxies: len(h.Cfg.Prefixes()), CookieSecure: h.cookieSecure, CookieSameSite: "Strict",
		RateLimits: postureRateLimits{
			ChallengePerMinuteIP:      h.Cfg.Limits.ChallengePerMinuteIP,
			ChallengePerMinuteSession: h.Cfg.Limits.ChallengePerMinuteSession,
			VerifyPerMinuteSession:    h.Cfg.Limits.VerifyPerMinuteSession,
			VerifyPerMinuteIP:         h.Cfg.Limits.VerifyPerMinuteIP,
			SiteVerifyPerMinute:       h.Cfg.Limits.SiteVerifyPerMinute,
			AdminLoginPerMinute:       h.Cfg.Limits.AdminLoginPerMinute,
		},
		AuditRetentionDays: retentionDays, IPAnonymization: ipAnon, Version: h.Version, NetworkFeeds: len(h.Cfg.Risk.Network.Feeds),
		LoginChallengeEnabled: loginChallenge,
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"posture": posture, "audit": audit})
}
