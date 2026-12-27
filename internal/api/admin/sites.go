package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

type siteListItem struct {
	domain.Site
	PublicKey   string               `json:"public_key"`
	ActiveKeyID string               `json:"active_key_id"`
	Stats       storage.SiteStats24h `json:"stats"`
}

type keyPairResponse struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	SecretKey string `json:"secret_key"`
}

func validSiteName(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 1 || len(s) > 64 {
		return "", false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return s, true
}

func activeKey(keys []domain.SiteKey) *domain.SiteKey {
	for i := range keys {
		if keys[i].RevokedAt == nil {
			return &keys[i]
		}
	}
	return nil
}

// ListSites handles GET /api/v1/admin/sites.
func (h *Handler) ListSites(w http.ResponseWriter, r *http.Request, auth *adminSession) {
	ctx := r.Context()
	sites, err := h.Store.ListSites(ctx)
	if err != nil {
		h.Log.Error("list sites failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if auth != nil && auth.Scope == "site" && auth.SiteID != "" {
		filtered := make([]domain.Site, 0, 1)
		for _, site := range sites {
			if site.ID == auth.SiteID {
				filtered = append(filtered, site)
			}
		}
		sites = filtered
	}
	out := make([]siteListItem, 0, len(sites))
	now := h.now()
	for _, site := range sites {
		item := siteListItem{Site: site}
		if keys, kerr := h.Store.ListKeys(ctx, site.ID); kerr == nil {
			if k := activeKey(keys); k != nil {
				item.PublicKey = k.PublicKey
				item.ActiveKeyID = k.ID
			}
		}
		if stats, serr := h.Store.SiteStats24h(ctx, site.ID, now); serr == nil {
			item.Stats = stats
		}
		out = append(out, item)
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"sites": out})
}

// CreateSite handles POST /api/v1/admin/sites.
func (h *Handler) CreateSite(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	var req struct {
		Name string `json:"name"`
	}
	if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	name, ok := validSiteName(req.Name)
	if !ok {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "site name must be between 1 and 64 characters")
		return
	}
	ctx := r.Context()
	now := h.now().UTC()
	kp, err := token.NewKeyPair()
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	site := &domain.Site{ID: token.NewID(token.PrefixSite, token.IDBytes), Name: name, CreatedAt: now, UpdatedAt: now}
	cfg := domain.DefaultSiteConfig()
	key := &domain.SiteKey{ID: kp.KeyID, SiteID: site.ID, PublicKey: kp.PublicKey, SecretHash: kp.SecretHash, CreatedAt: now}
	if err := h.Store.CreateSite(ctx, site, &cfg, key); err != nil {
		if errors.Is(err, storage.ErrConflict) {
			middleware.WriteError(w, http.StatusConflict, "conflict", "a site with this name already exists")
			return
		}
		h.Log.Error("create site failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(ctx, site.ID, "site.created", "info", "site created", map[string]any{"name": site.Name, "site_id": site.ID})
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{
		"site":   site,
		"config": cfg,
		"keys":   keyPairResponse{KeyID: kp.KeyID, PublicKey: kp.PublicKey, SecretKey: kp.SecretKey},
	})
}

// GetSite handles GET /api/v1/admin/sites/{id}.
func (h *Handler) GetSite(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	ctx := r.Context()
	site, cfg, err := h.Store.GetSiteWithConfig(ctx, id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return
		}
		h.Log.Error("get site failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if site.Internal {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return
	}
	keys, err := h.Store.ListKeys(ctx, id)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if keys == nil {
		keys = []domain.SiteKey{}
	}
	stats, _ := h.Store.SiteStats24h(ctx, id, h.now())
	packs, err := h.Store.AssetPacks(ctx, id)
	if err != nil {
		h.Log.Error("list site packs failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if packs == nil {
		packs = []string{}
	}
	trafficMode, trafficAuto := "normal", true
	if h.Engine != nil {
		trafficMode, trafficAuto = h.Engine.TrafficMode(ctx, id)
	} else if m, manual, terr := h.Store.GetSiteTraffic(ctx, id); terr == nil {
		trafficMode, trafficAuto = m, !manual
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"site": site, "config": cfg, "keys": keys, "stats": stats, "packs": packs,
		"traffic": map[string]any{"mode": trafficMode, "auto": trafficAuto},
	})
}

// PatchSite handles PATCH /api/v1/admin/sites/{id}.
func (h *Handler) PatchSite(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	var req struct {
		Name   *string         `json:"name"`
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
	if req.Name == nil && len(req.Config) == 0 {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "nothing to update")
		return
	}
	ctx := r.Context()
	site, curCfg, err := h.Store.GetSiteWithConfig(ctx, id)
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
	var newName *string
	if req.Name != nil {
		n, ok := validSiteName(*req.Name)
		if !ok {
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "site name must be between 1 and 64 characters")
			return
		}
		newName = &n
	}
	var newCfg *domain.SiteConfig
	if len(req.Config) > 0 && string(req.Config) != "null" {
		merged, merr := domain.MergeConfig(*curCfg, req.Config)
		if merr != nil {
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", merr.Error())
			return
		}
		newCfg = &merged
	}
	if newCfg != nil && len(newCfg.Challenge.Image.Packs) > 0 {
		avail, aerr := h.Store.AssetPacks(ctx, id)
		if aerr != nil {
			h.Log.Error("list site packs failed", "error", aerr)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		have := make(map[string]bool, len(avail))
		for _, p := range avail {
			have[p] = true
		}
		for _, p := range newCfg.Challenge.Image.Packs {
			if !have[p] {
				middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed",
					fmt.Sprintf("challenge.image.packs: unknown pack %q for this site", p))
				return
			}
		}
	}
	updated, err := h.Store.UpdateSite(ctx, id, newName, newCfg, h.now().UTC())
	if err != nil {
		switch {
		case errors.Is(err, storage.ErrNotFound):
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		case errors.Is(err, storage.ErrConflict):
			middleware.WriteError(w, http.StatusConflict, "conflict", "a site with this name already exists")
		default:
			h.Log.Error("update site failed", "error", err)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		}
		return
	}
	cfgOut := *curCfg
	if newCfg != nil {
		cfgOut = *newCfg
	}
	h.audit(ctx, id, "site.updated", "info", "site updated", map[string]any{
		"name_changed": newName != nil, "config_changed": newCfg != nil, "site_name": updated.Name,
	})
	_ = site
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"site": updated, "config": cfgOut})
}

// DeleteSite handles DELETE /api/v1/admin/sites/{id}.
func (h *Handler) DeleteSite(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	ctx := r.Context()
	if site, err := h.Store.GetSite(ctx, id); err == nil && site.Internal {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return
	} else if err != nil && !errors.Is(err, storage.ErrNotFound) {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if err := h.Store.DeleteSite(ctx, id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return
		}
		h.Log.Error("delete site failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if h.Assets != nil {
		if aerr := h.Assets.DeleteSiteUploads(id); aerr != nil {
			h.Log.Error("delete site uploads failed", "site_id", id, "error", aerr)
		}
	}
	h.audit(ctx, id, "site.deleted", "warn", "site deleted", map[string]any{"site_id": id})
	w.WriteHeader(http.StatusNoContent)
}

// ListKeys handles GET /api/v1/admin/sites/{id}/keys.
func (h *Handler) ListKeys(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	ctx := r.Context()
	site, err := h.Store.GetSite(ctx, id)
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
	keys, err := h.Store.ListKeys(ctx, id)
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if keys == nil {
		keys = []domain.SiteKey{}
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

// RotateKeys handles POST /api/v1/admin/sites/{id}/keys/rotate.
func (h *Handler) RotateKeys(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	ctx := r.Context()
	site, err := h.Store.GetSite(ctx, id)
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
	kp, err := token.NewKeyPair()
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	now := h.now().UTC()
	key := &domain.SiteKey{ID: kp.KeyID, SiteID: id, PublicKey: kp.PublicKey, SecretHash: kp.SecretHash, CreatedAt: now}
	revoked, err := h.Store.RotateKeys(ctx, id, key, now)
	if err != nil {
		h.Log.Error("rotate keys failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(ctx, id, "keys.rotated", "warn", "site keys rotated", map[string]any{"revoked": revoked, "key_id": kp.KeyID})
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{
		"keys":    keyPairResponse{KeyID: kp.KeyID, PublicKey: kp.PublicKey, SecretKey: kp.SecretKey},
		"revoked": revoked,
	})
}
