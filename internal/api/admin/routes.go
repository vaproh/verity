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

	mux.HandleFunc("GET /api/v1/admin/api-keys", h.authed(h.ListAPIKeys))
	mux.HandleFunc("POST /api/v1/admin/api-keys", h.authed(h.CreateAPIKey))
	mux.HandleFunc("DELETE /api/v1/admin/api-keys/{id}", h.authed(h.RevokeAPIKey))

	mux.HandleFunc("GET /api/v1/admin/webhooks", h.authed(h.ListWebhooks))
	mux.HandleFunc("POST /api/v1/admin/webhooks", h.authed(h.CreateWebhook))
	mux.HandleFunc("PATCH /api/v1/admin/webhooks/{id}", h.authed(h.UpdateWebhook))
	mux.HandleFunc("DELETE /api/v1/admin/webhooks/{id}", h.authed(h.DeleteWebhook))

	mux.HandleFunc("POST /api/v1/admin/share-links", h.authed(h.CreateShareLink))
	mux.HandleFunc("GET /api/v1/admin/share-links", h.authed(h.ListShareLinks))
	mux.HandleFunc("DELETE /api/v1/admin/share-links/{id}", h.authed(h.DeleteShareLink))
	mux.HandleFunc("GET /api/v1/admin/sites/{id}/share-links", h.authed(h.ListSiteShareLinks))
	mux.HandleFunc("POST /api/v1/admin/sites/{id}/share-links", h.authed(h.CreateSiteShareLink))
	mux.HandleFunc("DELETE /api/v1/admin/sites/{id}/share-links/{linkId}", h.authed(h.DeleteSiteShareLink))
	mux.HandleFunc("GET /api/v1/admin/sites/{id}/edge", h.authed(h.GetEdgeInfo))
	mux.HandleFunc("POST /api/v1/admin/security/retention", h.authed(h.SetSecurityRetention))

	mux.HandleFunc("GET /api/v1/admin/analytics/export", h.authed(h.ExportAnalytics))
	mux.HandleFunc("GET /api/v1/admin/audit/export", h.authed(h.ExportAudit))
	mux.HandleFunc("GET /api/v1/admin/audit/events", h.authed(h.AuditEvents))

	mux.HandleFunc("GET /api/v1/admin/config/export", h.authed(h.ExportConfig))
	mux.HandleFunc("GET /api/v1/admin/sites/{id}/config/export", h.authed(h.ExportSiteConfig))
	mux.HandleFunc("POST /api/v1/admin/sites/{id}/config/import", h.authed(h.ImportSiteConfig))

	mux.HandleFunc("GET /api/v1/admin/accounts", h.authed(h.ListAccounts))
	mux.HandleFunc("POST /api/v1/admin/accounts/report", h.authed(h.ReportAccount))

	mux.HandleFunc("GET /api/v1/admin/sites/{id}/form-proxy", h.authed(h.GetFormProxy))
	mux.HandleFunc("PUT /api/v1/admin/sites/{id}/form-proxy", h.authed(h.SetFormProxy))
	mux.HandleFunc("DELETE /api/v1/admin/sites/{id}/form-proxy", h.authed(h.DeleteFormProxy))

	mux.HandleFunc("POST /api/v1/admin/sites/{id}/edge-token", h.authed(h.MintEdgeToken))

	mux.HandleFunc("GET /api/v1/admin/devices", h.authed(h.ListDevices))
	mux.HandleFunc("POST /api/v1/admin/devices", h.authed(h.CreateDevice))
	mux.HandleFunc("DELETE /api/v1/admin/devices/{id}", h.authed(h.RevokeDevice))

	mux.HandleFunc("/api/v1/admin/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		middleware.WriteError(w, http.StatusNotFound, "not_found", "endpoint not found")
	})
}
