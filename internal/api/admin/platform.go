package admin

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

var (
	accountActionRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	flagRe          = regexp.MustCompile(`^[a-z0-9_:-]{1,64}$`)
	hostnameRe      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// --- admin API keys ---

// ListAPIKeys handles GET /api/v1/admin/api-keys.
func (h *Handler) ListAPIKeys(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	keys, err := h.Store.ListAPIKeys(r.Context())
	if err != nil {
		h.Log.Error("list api keys failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"api_keys": keys})
}

// CreateAPIKey handles POST /api/v1/admin/api-keys.
func (h *Handler) CreateAPIKey(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	var req struct {
		Name   string `json:"name"`
		Scope  string `json:"scope"`
		SiteID string `json:"site_id"`
	}
	if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 80 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "name must be between 1 and 80 characters")
		return
	}
	for _, c := range name {
		if unicode.IsControl(c) {
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "name must not contain control characters")
			return
		}
	}
	scope := strings.TrimSpace(req.Scope)
	if scope != "read" && scope != "site" && scope != "full" {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "scope must be read, site or full")
		return
	}
	var siteID *string
	if sid := strings.TrimSpace(req.SiteID); sid != "" {
		site, ok := h.requireSite(w, r, sid)
		if !ok {
			return
		}
		siteID = &site.ID
	} else if scope == "site" {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "site_id is required for scope=site")
		return
	}
	raw, err := token.Random(32)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	plain := "vak_" + raw
	k := &domain.AdminAPIKey{
		ID: token.NewID("ak", 12), Name: name, TokenHash: token.Hash(plain),
		Scope: scope, SiteID: siteID, CreatedAt: h.now().UTC(),
	}
	if err := h.Store.CreateAPIKey(r.Context(), k); err != nil {
		h.Log.Error("create api key failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), "", "admin.api_key_created", "info", "admin API key created", map[string]any{
		"key_id": k.ID, "name": name, "scope": scope, "site_id": h.siteIDOf(siteID),
	})
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{"api_key": k, "token": plain})
}

// RevokeAPIKey handles DELETE /api/v1/admin/api-keys/{id}.
func (h *Handler) RevokeAPIKey(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	ok, err := h.Store.RevokeAPIKey(r.Context(), id, h.now().UTC())
	if err != nil {
		h.Log.Error("revoke api key failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if !ok {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "API key not found")
		return
	}
	h.audit(r.Context(), "", "admin.api_key_revoked", "warn", "admin API key revoked", map[string]any{"key_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// --- share links ---

// CreateShareLink handles POST /api/v1/admin/share-links.
func (h *Handler) CreateShareLink(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	var req struct {
		SiteID           string `json:"site_id"`
		Scope            string `json:"scope"`
		ExpiresInSeconds int    `json:"expires_in_seconds"`
	}
	if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	site, ok := h.requireSite(w, r, strings.TrimSpace(req.SiteID))
	if !ok {
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope != "analytics" && scope != "audit" {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "scope must be analytics or audit")
		return
	}
	ttl := req.ExpiresInSeconds
	if ttl == 0 {
		ttl = 86400
	}
	if ttl < 60 || ttl > 2592000 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "expires_in_seconds must be between 60 and 2592000")
		return
	}
	raw, err := token.Random(32)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	now := h.now().UTC()
	l := &domain.ShareLink{
		ID: token.NewID("shr", 12), SiteID: site.ID, TokenHash: token.Hash(raw),
		Scope: scope, ExpiresAt: now.Add(time.Duration(ttl) * time.Second), CreatedAt: now,
	}
	if err := h.Store.CreateShareLink(r.Context(), l); err != nil {
		h.Log.Error("create share link failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), site.ID, "share_link.created", "info", "share link created", map[string]any{
		"share_link_id": l.ID, "scope": scope, "expires_at": l.ExpiresAt,
	})
	base := strings.TrimSuffix(h.Cfg.BaseURL, "/")
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{
		"share_link": l, "token": raw, "url": base + "/share/" + raw,
	})
}

// ListShareLinks handles GET /api/v1/admin/share-links.
func (h *Handler) ListShareLinks(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	if siteID != "" {
		if _, ok := h.requireSite(w, r, siteID); !ok {
			return
		}
	}
	links, err := h.Store.ListShareLinks(r.Context(), siteID)
	if err != nil {
		h.Log.Error("list share links failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"share_links": links})
}

// DeleteShareLink handles DELETE /api/v1/admin/share-links/{id}.
func (h *Handler) DeleteShareLink(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	ok, err := h.Store.DeleteShareLink(r.Context(), id)
	if err != nil {
		h.Log.Error("delete share link failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if !ok {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "share link not found")
		return
	}
	h.audit(r.Context(), "", "share_link.revoked", "warn", "share link revoked", map[string]any{"share_link_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// --- analytics / audit exports ---

type analyticsQuery struct {
	siteID   string
	rng      string
	from     time.Time
	to       time.Time
	interval string
}

func (h *Handler) parseAnalyticsQuery(w http.ResponseWriter, r *http.Request) (analyticsQuery, bool) {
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
		return analyticsQuery{}, false
	}
	if siteID != "" {
		if _, ok := h.requireSite(w, r, siteID); !ok {
			return analyticsQuery{}, false
		}
	}
	return analyticsQuery{siteID: siteID, rng: rng, from: from, to: now, interval: interval}, true
}

// ExportAnalytics handles GET /api/v1/admin/analytics/export?site_id=&range=&format=csv|ndjson.
func (h *Handler) ExportAnalytics(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	aq, ok := h.parseAnalyticsQuery(w, r)
	if !ok {
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "ndjson" {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "format must be csv or ndjson")
		return
	}
	a, err := h.Store.Analytics(r.Context(), aq.siteID, aq.from.UnixMilli(), aq.to.UnixMilli(), aq.interval)
	if err != nil {
		h.Log.Error("analytics export failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	a.Range, a.Interval = aq.rng, aq.interval
	if format == "ndjson" {
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="analytics.ndjson"`)
		enc := json.NewEncoder(w)
		for _, p := range a.Series {
			if err := enc.Encode(p); err != nil {
				return
			}
		}
		return
	}
	rows := make([][]string, 0, len(a.Series))
	for _, p := range a.Series {
		rows = append(rows, []string{
			time.UnixMilli(p.T).UTC().Format(time.RFC3339),
			strconv.Itoa(p.Requests), strconv.Itoa(p.Verified), strconv.Itoa(p.Failed),
			strconv.Itoa(p.Blocked), strconv.Itoa(p.RateLimited),
		})
	}
	writeCSV(w, "analytics.csv", []string{"bucket", "requests", "verified", "failed", "blocked", "rate_limited"}, rows)
}

func writeCSV(w http.ResponseWriter, filename string, header []string, rows [][]string) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	cw := csv.NewWriter(w)
	_ = cw.Write(header)
	for _, row := range rows {
		_ = cw.Write(row)
	}
	cw.Flush()
}

func (h *Handler) serveAudit(w http.ResponseWriter, r *http.Request, forceCSV bool) {
	q := r.URL.Query()
	siteID := strings.TrimSpace(q.Get("site_id"))
	if siteID != "" {
		if _, ok := h.requireSite(w, r, siteID); !ok {
			return
		}
	}
	event := strings.TrimSpace(q.Get("event"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "json"
	}
	if forceCSV {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "format must be json or csv")
		return
	}
	events, err := h.Store.ListAudit(r.Context(), siteID, event, limit)
	if err != nil {
		h.Log.Error("list audit events failed", "error", err)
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
		writeCSV(w, "audit.csv", []string{"id", "ts", "site_id", "actor", "event", "level", "message", "data"}, rows)
		return
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"events": events})
}

// AuditEvents handles GET /api/v1/admin/audit/events (JSON or CSV).
func (h *Handler) AuditEvents(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	h.serveAudit(w, r, false)
}

// ExportAudit handles GET /api/v1/admin/audit/export (CSV).
func (h *Handler) ExportAudit(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	h.serveAudit(w, r, true)
}

// --- config export / import ---

// ExportConfig handles GET /api/v1/admin/config/export.
func (h *Handler) ExportConfig(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	redacted := *h.Cfg
	redacted.Admin.Password = ""
	redacted.Admin.PasswordHash = ""
	w.Header().Set("Content-Disposition", `attachment; filename="verity-config.redacted.json"`)
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"config": redacted, "redacted": true, "exported_at": h.now().UTC(),
	})
}

// ExportSiteConfig handles GET /api/v1/admin/sites/{id}/config/export.
func (h *Handler) ExportSiteConfig(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	_, cfg, err := h.Store.GetSiteWithConfig(r.Context(), site.ID)
	if err != nil {
		h.Log.Error("get site config failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="site-config-`+site.ID+`.json"`)
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"site": site, "config": cfg, "exported_at": h.now().UTC(),
	})
}

// ImportSiteConfig handles POST /api/v1/admin/sites/{id}/config/import.
func (h *Handler) ImportSiteConfig(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		Config json.RawMessage `json:"config"`
	}
	if err := middleware.DecodeJSON(r, 256<<10, &req); err != nil {
		if errors.Is(err, middleware.ErrBodyTooLarge) {
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
			return
		}
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	if len(req.Config) == 0 || string(req.Config) == "null" {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "field 'config' is required")
		return
	}
	merged, err := domain.MergeConfig(domain.DefaultSiteConfig(), req.Config)
	if err != nil {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if len(merged.Challenge.Image.Packs) > 0 {
		avail, aerr := h.Store.AssetPacks(r.Context(), site.ID)
		if aerr != nil {
			h.Log.Error("list site packs failed", "error", aerr)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		have := make(map[string]bool, len(avail))
		for _, p := range avail {
			have[p] = true
		}
		for _, p := range merged.Challenge.Image.Packs {
			if !have[p] {
				middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed",
					fmt.Sprintf("challenge.image.packs: unknown pack %q for this site", p))
				return
			}
		}
	}
	now := h.now().UTC()
	if err := h.Store.UpdateSiteConfig(r.Context(), site.ID, &merged, now); err != nil {
		h.Log.Error("import site config failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), site.ID, "site.config_imported", "warn", "site configuration imported", map[string]any{"site_id": site.ID})
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"site": site, "config": merged})
}

// --- accounts (beta) ---

func flagWeight(flag string) int {
	switch flag {
	case "credential_stuffing", "spraying", "impossible_travel":
		return 2
	case "disposable_email", "new_device":
		return 1
	default:
		return 1
	}
}

// ListAccounts handles GET /api/v1/admin/accounts?site_id=.
func (h *Handler) ListAccounts(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	if siteID != "" {
		if _, ok := h.requireSite(w, r, siteID); !ok {
			return
		}
	}
	accounts, err := h.Store.ListAccounts(r.Context(), siteID)
	if err != nil {
		h.Log.Error("list accounts failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if len(accounts) > 500 {
		accounts = accounts[:500]
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"accounts": accounts})
}

// ReportAccount handles POST /api/v1/admin/accounts/report.
func (h *Handler) ReportAccount(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	var req struct {
		SiteID    string   `json:"site_id"`
		Action    string   `json:"action"`
		AccountID string   `json:"account_id"`
		IP        string   `json:"ip"`
		UserAgent string   `json:"user_agent"`
		RiskFlags []string `json:"risk_flags"`
	}
	if err := middleware.DecodeJSON(r, 16<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	site, ok := h.requireSite(w, r, strings.TrimSpace(req.SiteID))
	if !ok {
		return
	}
	action := strings.TrimSpace(req.Action)
	if action != "login" && action != "signup" {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "action must be login or signup")
		return
	}
	accountID := strings.TrimSpace(req.AccountID)
	if accountID == "" || len(accountID) > 256 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "account_id must be between 1 and 256 characters")
		return
	}
	ip := strings.TrimSpace(req.IP)
	if ip != "" && net.ParseIP(ip) == nil {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "ip must be a valid IPv4 or IPv6 address")
		return
	}
	if len(req.UserAgent) > 1024 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "user_agent is too long")
		return
	}
	flags := make([]string, 0, len(req.RiskFlags))
	seen := map[string]bool{}
	for _, raw := range req.RiskFlags {
		f := strings.ToLower(strings.TrimSpace(raw))
		if !flagRe.MatchString(f) {
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "risk_flags entries must be 1-64 lowercase letters, digits, '_', ':' or '-'")
			return
		}
		if !seen[f] {
			seen[f] = true
			flags = append(flags, f)
		}
	}
	if len(flags) > 16 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "at most 16 risk flags are allowed")
		return
	}
	score := 0
	reasons := make([]string, 0, len(flags)+1)
	for _, f := range flags {
		score += flagWeight(f)
		reasons = append(reasons, f)
	}
	verdict := "allow"
	switch {
	case score >= 3:
		verdict = "deny"
	case score >= 2:
		verdict = "challenge"
	}
	if score == 0 {
		reasons = append(reasons, "no_risk_flags")
	}
	now := h.now().UTC()
	accountHash := h.Engine.AccountHash(site.ID, accountID)
	rec := &domain.Account{
		ID: token.NewID("acct", 12), SiteID: site.ID, AccountHash: accountHash,
		CreatedAt: now, LastSeenAt: now, Flags: flags,
	}
	stored, err := h.Store.UpsertAccount(r.Context(), rec)
	if err != nil {
		h.Log.Error("upsert account failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	level := "info"
	if verdict != "allow" {
		level = "warn"
	}
	h.audit(r.Context(), site.ID, "account.reported", level, "account risk report evaluated", map[string]any{
		"account_hash": accountHash, "action": action, "verdict": verdict, "score": score,
		"ip_hash": h.Engine.HashIP(ip),
	})
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"verdict": verdict, "reasons": reasons, "score": score, "action": action,
		"site_id": site.ID, "account_hash": accountHash,
		"account": map[string]any{"id": stored.ID, "created_at": stored.CreatedAt, "last_seen_at": stored.LastSeenAt, "flags": stored.Flags},
	})
}

// --- form proxy admin config ---

// GetFormProxy handles GET /api/v1/admin/sites/{id}/form-proxy.
func (h *Handler) GetFormProxy(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	dest, err := h.Store.GetFormDestination(r.Context(), site.ID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteJSON(w, http.StatusOK, map[string]any{"form_proxy": nil})
			return
		}
		h.Log.Error("get form proxy failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"form_proxy": dest})
}

// SetFormProxy handles PUT /api/v1/admin/sites/{id}/form-proxy.
func (h *Handler) SetFormProxy(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		DestURL   string   `json:"dest_url"`
		Allowlist []string `json:"allowlist"`
	}
	if err := middleware.DecodeJSON(r, 16<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	destURL, err := middleware.ValidatePublicHTTPSURL(req.DestURL)
	if err != nil {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	allow := make([]string, 0, len(req.Allowlist))
	seen := map[string]bool{}
	for _, raw := range req.Allowlist {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || !hostnameRe.MatchString(host) {
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "allowlist entries must be plain public hostnames")
			return
		}
		if !seen[host] {
			seen[host] = true
			allow = append(allow, host)
		}
	}
	if len(allow) > 32 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "allowlist may contain at most 32 entries")
		return
	}
	if len(allow) > 0 {
		host := strings.ToLower(destURL.Hostname())
		listed := false
		for _, allowed := range allow {
			if allowed == host {
				listed = true
				break
			}
		}
		if !listed {
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "dest_url host must be listed in allowlist")
			return
		}
	}
	now := h.now().UTC()
	dest := &domain.FormDestination{
		SiteID: site.ID, DestURL: destURL.String(), Allowlist: allow,
		CreatedAt: now, UpdatedAt: now,
	}
	existing, gerr := h.Store.GetFormDestination(r.Context(), site.ID)
	if gerr == nil {
		dest.CreatedAt = existing.CreatedAt
		dest.ForwardSecret = existing.ForwardSecret
	} else if !errors.Is(gerr, storage.ErrNotFound) {
		h.Log.Error("get form proxy failed", "error", gerr)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if dest.ForwardSecret == "" {
		sec, rerr := token.Random(32)
		if rerr != nil {
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		dest.ForwardSecret = sec
	}
	if err := h.Store.SetFormDestination(r.Context(), dest); err != nil {
		h.Log.Error("set form proxy failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), site.ID, "form_proxy.updated", "warn", "form proxy destination updated", map[string]any{
		"site_id": site.ID, "dest_url": dest.DestURL, "allowlist_count": len(allow),
	})
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"form_proxy": dest})
}

// DeleteFormProxy handles DELETE /api/v1/admin/sites/{id}/form-proxy.
func (h *Handler) DeleteFormProxy(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	removed, err := h.Store.DeleteFormDestination(r.Context(), site.ID)
	if err != nil {
		h.Log.Error("delete form proxy failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if removed {
		h.audit(r.Context(), site.ID, "form_proxy.deleted", "warn", "form proxy destination deleted", map[string]any{"site_id": site.ID})
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- edge tokens ---

type edgeClaims struct {
	Sub    string `json:"sub"`
	Site   string `json:"site"`
	Action string `json:"action"`
	Aud    string `json:"aud"`
	Iat    int64  `json:"iat"`
	Exp    int64  `json:"exp"`
}

// MintEdgeToken handles POST /api/v1/admin/sites/{id}/edge-token.
func (h *Handler) MintEdgeToken(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		Sub        string `json:"sub"`
		Action     string `json:"action"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if r.ContentLength != 0 {
		if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
			middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
			return
		}
	}
	sub := strings.TrimSpace(req.Sub)
	if sub == "" {
		sub = "edge"
	}
	if len(sub) > 128 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "sub must be at most 128 characters")
		return
	}
	action := strings.TrimSpace(req.Action)
	if action == "" {
		action = "default"
	}
	if !accountActionRe.MatchString(action) {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "action must match [A-Za-z0-9_.:-]{1,64}")
		return
	}
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = 3600
	}
	if ttl < 60 || ttl > 2592000 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "ttl_seconds must be between 60 and 2592000")
		return
	}
	signer, err := h.Engine.EdgeSigner(r.Context())
	if err != nil {
		h.Log.Error("edge signer failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	now := h.now().UTC()
	claims := edgeClaims{
		Sub: sub, Site: site.ID, Action: action, Aud: "edge",
		Iat: now.Unix(), Exp: now.Add(time.Duration(ttl) * time.Second).Unix(),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	enc := base64.RawURLEncoding.EncodeToString(payload)
	sig, err := signer.Sign([]byte(enc))
	if err != nil {
		h.Log.Error("edge token sign failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), site.ID, "edge_token.minted", "info", "edge token minted", map[string]any{
		"site_id": site.ID, "sub": sub, "action": action, "exp": claims.Exp,
	})
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{
		"token": "edge_" + enc + "." + sig, "claims": claims, "expires_at": claims.Exp,
		"public_key": signer.PublicKey(),
	})
}

// --- dashboard-aligned site-scoped aliases ---

const metaRetentionDays = "security_audit_retention_days"
const metaIPAnonymization = "security_ip_anonymization"

func shareLinkView(l *domain.ShareLink, url string, now time.Time) map[string]any {
	active := l.ExpiresAt.After(now)
	return map[string]any{
		"id": l.ID, "site_id": l.SiteID, "label": l.Label, "scope": l.Scope,
		"url": url, "expires_at": l.ExpiresAt, "created_at": l.CreatedAt,
		"views": 0, "active": active,
	}
}

// ListSiteShareLinks handles GET /api/v1/admin/sites/{id}/share-links.
func (h *Handler) ListSiteShareLinks(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	links, err := h.Store.ListShareLinks(r.Context(), site.ID)
	if err != nil {
		h.Log.Error("list share links failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	now := h.now().UTC()
	out := make([]map[string]any, 0, len(links))
	for i := range links {
		out = append(out, shareLinkView(&links[i], "", now))
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"share_links": out})
}

// CreateSiteShareLink handles POST /api/v1/admin/sites/{id}/share-links.
func (h *Handler) CreateSiteShareLink(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		Label            string `json:"label"`
		Scope            string `json:"scope"`
		ExpiresInDays    int    `json:"expires_in_days"`
		ExpiresInSeconds int    `json:"expires_in_seconds"`
	}
	if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "analytics"
	}
	if scope != "analytics" && scope != "audit" {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "scope must be analytics or audit")
		return
	}
	label := strings.TrimSpace(req.Label)
	if len(label) > 64 || strings.ContainsAny(label, "\r\n<>") {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "label must be at most 64 characters")
		return
	}
	ttl := req.ExpiresInSeconds
	if ttl == 0 {
		days := req.ExpiresInDays
		if days == 0 {
			days = 7
		}
		if days < 1 || days > 365 {
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "expires_in_days must be between 1 and 365")
			return
		}
		ttl = days * 86400
	}
	if ttl < 60 || ttl > 2592000 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "expires_in_seconds must be between 60 and 2592000")
		return
	}
	raw, err := token.Random(32)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	now := h.now().UTC()
	l := &domain.ShareLink{
		ID: token.NewID("shr", 12), SiteID: site.ID, TokenHash: token.Hash(raw),
		Scope: scope, Label: label, ExpiresAt: now.Add(time.Duration(ttl) * time.Second), CreatedAt: now,
	}
	if err := h.Store.CreateShareLink(r.Context(), l); err != nil {
		h.Log.Error("create share link failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), site.ID, "share_link.created", "info", "share link created", map[string]any{
		"share_link_id": l.ID, "scope": scope, "label": label, "expires_at": l.ExpiresAt,
	})
	url := strings.TrimSuffix(h.Cfg.BaseURL, "/") + "/share/" + raw
	view := shareLinkView(l, url, now)
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{
		"share_link": l, "link": view, "token": raw, "url": url,
	})
}

// DeleteSiteShareLink handles DELETE /api/v1/admin/sites/{id}/share-links/{linkId}.
func (h *Handler) DeleteSiteShareLink(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	id := r.PathValue("linkId")
	links, err := h.Store.ListShareLinks(r.Context(), site.ID)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	found := false
	for _, l := range links {
		if l.ID == id {
			found = true
			break
		}
	}
	if !found {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "share link not found")
		return
	}
	if _, err := h.Store.DeleteShareLink(r.Context(), id); err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), site.ID, "share_link.revoked", "warn", "share link revoked", map[string]any{"share_link_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// GetEdgeInfo handles GET /api/v1/admin/sites/{id}/edge.
func (h *Handler) GetEdgeInfo(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	signer, err := h.Engine.EdgeSigner(r.Context())
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"edge": map[string]any{
		"algorithm": "ML-DSA-65", "key_id": "edge-mldsa65-v1", "public_key": signer.PublicKey(),
		"verify_url": strings.TrimSuffix(h.Cfg.BaseURL, "/") + "/api/v1/edge/keys",
		"header":     "X-Verity-Edge", "clock_skew_seconds": 60, "site_id": site.ID,
	}})
}

// SetSecurityRetention handles POST /api/v1/admin/security/retention.
// shortcut: stores dashboard-managed retention/anonymization preferences in
// meta; startup config remains the source for the background cleanup interval
// and IPs are always stored as keyed hashes regardless of the toggle.
func (h *Handler) SetSecurityRetention(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	var req struct {
		AuditRetentionDays int   `json:"audit_retention_days"`
		IPAnonymization    *bool `json:"ip_anonymization"`
	}
	if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	if req.AuditRetentionDays < 7 || req.AuditRetentionDays > 365 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "audit_retention_days must be between 7 and 365")
		return
	}
	if req.IPAnonymization == nil {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "ip_anonymization must be a boolean")
		return
	}
	ctx := r.Context()
	if err := h.Store.SetMeta(ctx, metaRetentionDays, strconv.Itoa(req.AuditRetentionDays)); err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	val := "0"
	if *req.IPAnonymization {
		val = "1"
	}
	if err := h.Store.SetMeta(ctx, metaIPAnonymization, val); err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(ctx, "", "security.retention_updated", "warn", "retention and IP anonymization settings updated", map[string]any{
		"audit_retention_days": req.AuditRetentionDays, "ip_anonymization": *req.IPAnonymization,
	})
	h.Security(w, r, nil)
}
