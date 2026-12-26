package admin

import (
	"errors"
	"net/http"
	"strings"
	"unicode"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

type integrityItem struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Kind      string `json:"kind"`
	Token     string `json:"token"`
	URL       string `json:"url"`
	Hits      int    `json:"hits"`
	CreatedAt any    `json:"created_at"`
	ExpiresAt any    `json:"expires_at"`
}

func (h *Handler) integrityItem(m domain.IntegrityMarker) integrityItem {
	base := strings.TrimSuffix(h.Cfg.BaseURL, "/")
	if base == "" {
		base = ""
	}
	item := integrityItem{
		ID: m.ID, Label: m.Label, Kind: m.Kind, Token: m.Token,
		URL: base + "/c/" + m.Token, Hits: m.Hits, CreatedAt: m.CreatedAt.UTC(),
	}
	if m.ExpiresAt != nil {
		item.ExpiresAt = m.ExpiresAt.UTC()
	}
	return item
}

func (h *Handler) siteOr404(w http.ResponseWriter, r *http.Request) (*domain.Site, bool) {
	id := r.PathValue("id")
	site, err := h.Store.GetSite(r.Context(), id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return nil, false
		}
		h.Log.Error("get site failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return nil, false
	}
	if site.Internal {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return nil, false
	}
	return site, true
}

// ListIntegrity handles GET /api/v1/admin/sites/{id}/integrity.
func (h *Handler) ListIntegrity(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	items, err := h.Store.ListIntegrityMarkers(r.Context(), site.ID)
	if err != nil {
		h.Log.Error("list integrity markers failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	out := make([]integrityItem, 0, len(items))
	for _, m := range items {
		out = append(out, h.integrityItem(m))
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"items": out})
}

func validIntegrityLabel(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 1 || len(s) > 60 {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}

// CreateIntegrity handles POST /api/v1/admin/sites/{id}/integrity.
func (h *Handler) CreateIntegrity(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		Label string `json:"label"`
		Kind  string `json:"kind"`
	}
	if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	label, ok := validIntegrityLabel(req.Label)
	if !ok {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "label must be between 1 and 60 characters")
		return
	}
	if req.Kind == "" {
		req.Kind = "marker"
	}
	if req.Kind != "field" && req.Kind != "link" && req.Kind != "marker" {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "kind must be field, link or marker")
		return
	}
	ctx := r.Context()
	now := h.now().UTC()
	m := &domain.IntegrityMarker{
		ID: token.NewID("itm", 12), SiteID: site.ID, Label: label, Kind: req.Kind,
		Token: token.NewID("vc", 18), CreatedAt: now,
	}
	if err := h.Store.CreateIntegrityMarker(ctx, m); err != nil {
		h.Log.Error("create integrity marker failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(ctx, site.ID, "integrity.created", "info", "integrity marker created", map[string]any{
		"item_id": m.ID, "kind": m.Kind, "label": m.Label,
	})
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{"item": h.integrityItem(*m)})
}

// DeleteIntegrity handles DELETE /api/v1/admin/sites/{id}/integrity/{itemId}.
func (h *Handler) DeleteIntegrity(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	itemID := r.PathValue("itemId")
	if err := h.Store.DeleteIntegrityMarker(r.Context(), site.ID, itemID); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "integrity item not found")
			return
		}
		h.Log.Error("delete integrity marker failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), site.ID, "integrity.deleted", "info", "integrity marker deleted", map[string]any{"item_id": itemID})
	w.WriteHeader(http.StatusNoContent)
}

// SetTraffic handles PUT /api/v1/admin/sites/{id}/traffic.
func (h *Handler) SetTraffic(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	site, ok := h.siteOr404(w, r)
	if !ok {
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := middleware.DecodeJSON(r, 4<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	mode := strings.TrimSpace(req.Mode)
	manual := mode != ""
	if manual {
		switch mode {
		case "normal", "guarded", "under_attack", "block_new":
		default:
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "mode must be normal, guarded, under_attack, block_new or empty for auto")
			return
		}
	}
	resolved, auto, err := h.Engine.SetTrafficMode(r.Context(), site.ID, mode, manual, h.now().UTC())
	if err != nil {
		h.Log.Error("set traffic mode failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"traffic": map[string]any{"mode": resolved, "auto": auto}})
}
