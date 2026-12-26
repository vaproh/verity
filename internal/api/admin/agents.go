package admin

import (
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
)

// AgentCatalog handles GET /api/v1/admin/agents/catalog.
func (h *Handler) AgentCatalog(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"categories": domain.AgentCategories,
		"actions":    domain.AgentActions,
		"providers":  domain.AgentProviders,
		"verified_crawlers": []string{
			"googlebot", "bingbot", "gptbot", "oai-searchbot", "chatgpt-user", "perplexitybot",
		},
	})
}

// SimulateAgent handles POST /api/v1/admin/agents/simulate.
func (h *Handler) SimulateAgent(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	var req struct {
		SiteID    string `json:"site_id"`
		UserAgent string `json:"user_agent"`
		IP        string `json:"ip"`
	}
	if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	req.UserAgent = strings.TrimSpace(req.UserAgent)
	req.IP = strings.TrimSpace(req.IP)
	if req.SiteID == "" || len(req.UserAgent) < 1 || len(req.UserAgent) > 512 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "site_id and user_agent (1-512 chars) are required")
		return
	}
	if req.IP == "" || net.ParseIP(req.IP) == nil {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "ip must be a valid IPv4 or IPv6 address")
		return
	}
	site, cfg, err := h.Store.GetSiteWithConfig(r.Context(), req.SiteID)
	if err != nil || site.Internal {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return
	}
	res := h.Engine.SimulateAgent(r.Context(), site.ID, cfg, req.UserAgent, req.IP)
	middleware.WriteJSON(w, http.StatusOK, res)
}

// AgentSummary handles GET /api/v1/admin/sites/{id}/agents/summary.
func (h *Handler) AgentSummary(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	since := h.now().UTC().Add(-24 * time.Hour)
	counts, err := h.Store.AgentOutcomeCounts(ctx, site.ID, since)
	if err != nil {
		h.Log.Error("agent outcome counts failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	middleware.WriteJSON(w, http.StatusOK, counts)
}
