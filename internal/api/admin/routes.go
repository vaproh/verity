package admin

import (
	"net/http"

	"github.com/vaproh/verity/internal/api/middleware"
)

// Register attaches all admin routes to mux. Authentication, rate limiting
// and CSRF checks are applied by authed for every route except login.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/admin/login", h.Login)
	mux.HandleFunc("GET /api/v1/admin/login/config", h.LoginConfig)

	mux.HandleFunc("POST /api/v1/admin/logout", h.authed(h.Logout))
	mux.HandleFunc("GET /api/v1/admin/me", h.authed(h.Me))
	mux.HandleFunc("POST /api/v1/admin/password", h.authed(h.ChangePassword))

	mux.HandleFunc("GET /api/v1/admin/sites", h.authed(h.ListSites))
	mux.HandleFunc("POST /api/v1/admin/sites", h.authed(h.CreateSite))
	mux.HandleFunc("GET /api/v1/admin/sites/{id}", h.authed(h.GetSite))
	mux.HandleFunc("PATCH /api/v1/admin/sites/{id}", h.authed(h.PatchSite))
	mux.HandleFunc("DELETE /api/v1/admin/sites/{id}", h.authed(h.DeleteSite))
	mux.HandleFunc("PUT /api/v1/admin/sites/{id}/traffic", h.authed(h.SetTraffic))
	mux.HandleFunc("GET /api/v1/admin/sites/{id}/integrity", h.authed(h.ListIntegrity))
	mux.HandleFunc("POST /api/v1/admin/sites/{id}/integrity", h.authed(h.CreateIntegrity))
	mux.HandleFunc("DELETE /api/v1/admin/sites/{id}/integrity/{itemId}", h.authed(h.DeleteIntegrity))
	mux.HandleFunc("GET /api/v1/admin/sites/{id}/agents/summary", h.authed(h.AgentSummary))
	mux.HandleFunc("GET /api/v1/admin/agents/catalog", h.authed(h.AgentCatalog))
	mux.HandleFunc("POST /api/v1/admin/agents/simulate", h.authed(h.SimulateAgent))
	mux.HandleFunc("POST /api/v1/admin/sites/{id}/policies/evaluate", h.authed(h.EvaluatePolicy))
	mux.HandleFunc("GET /api/v1/admin/policies/presets", h.authed(h.PolicyPresets))
	mux.HandleFunc("GET /api/v1/admin/sites/{id}/keys", h.authed(h.ListKeys))
	mux.HandleFunc("POST /api/v1/admin/sites/{id}/keys/rotate", h.authed(h.RotateKeys))

	mux.HandleFunc("GET /api/v1/admin/analytics", h.authed(h.Analytics))
	mux.HandleFunc("GET /api/v1/admin/risk/decisions", h.authed(h.RiskDecisions))
	mux.HandleFunc("GET /api/v1/admin/security", h.authed(h.Security))
	mux.HandleFunc("POST /api/v1/admin/security/login-challenge", h.authed(h.SetLoginChallenge))

	mux.HandleFunc("GET /api/v1/admin/assets", h.authed(h.ListAssets))
	mux.HandleFunc("POST /api/v1/admin/assets", h.authed(h.UploadAsset))
	mux.HandleFunc("DELETE /api/v1/admin/assets/{id}", h.authed(h.DeleteAsset))

	mux.HandleFunc("/api/v1/admin/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		middleware.WriteError(w, http.StatusNotFound, "not_found", "endpoint not found")
	})
}
