package admin

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/assets"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

type assetJSON struct {
	*domain.Asset
	URL string `json:"url"`
}

func toAssetJSON(a domain.Asset) assetJSON {
	return assetJSON{Asset: &a, URL: "/api/v1/assets/" + a.ID + "/image"}
}

func toAssetJSONList(list []domain.Asset) []assetJSON {
	out := make([]assetJSON, 0, len(list))
	for _, a := range list {
		out = append(out, toAssetJSON(a))
	}
	return out
}

// ListAssets handles GET /api/v1/admin/assets.
func (h *Handler) ListAssets(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	q := r.URL.Query()
	siteID := strings.TrimSpace(q.Get("site_id"))
	scope := strings.TrimSpace(q.Get("scope"))
	if scope == "" {
		scope = "all"
		if siteID == "" {
			scope = "builtin"
		}
	}
	switch scope {
	case "all", "builtin", "site":
	default:
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "scope must be all, builtin or site")
		return
	}
	if scope == "site" && siteID == "" {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "site_id is required for scope=site")
		return
	}
	if siteID != "" {
		// Internal sites (admin sign-in verification) are invisible to the
		// asset management API, exactly like the other admin site routes.
		site, err := h.Store.GetSite(r.Context(), siteID)
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			h.Log.Error("list assets site lookup failed", "error", err)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		if err == nil && site.Internal {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
			return
		}
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	filter := storage.AssetFilter{
		SiteID: siteID, Scope: scope, Category: strings.TrimSpace(q.Get("category")),
		Query: strings.TrimSpace(q.Get("q")), Limit: limit, Offset: offset,
	}
	list, total, err := h.Store.ListAssets(r.Context(), filter)
	if err != nil {
		h.Log.Error("list assets failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	used := 0
	if siteID != "" {
		if n, cerr := h.Store.CountSiteAssets(r.Context(), siteID); cerr == nil {
			used = n
		}
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"assets": toAssetJSONList(list),
		"total":  total,
		"limit":  limit,
		"offset": offset,
		"quota":  map[string]int{"used": used, "limit": h.Assets.Config().PerSiteQuota},
	})
}

func isZipContent(data []byte, filename string) bool {
	if bytes.HasPrefix(data, []byte("PK\x03\x04")) || bytes.HasPrefix(data, []byte("PK\x05\x06")) || bytes.HasPrefix(data, []byte("PK\x07\x08")) {
		return true
	}
	if strings.HasSuffix(strings.ToLower(filename), ".zip") {
		return true
	}
	// MZ / ELF executables must never reach the image validator as an opaque blob.
	return false
}

// UploadAsset handles POST /api/v1/admin/assets (multipart image or ZIP upload).
func (h *Handler) UploadAsset(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	cfg := h.Assets.Config()
	maxFile := cfg.MaxZipBytes
	if cfg.MaxUploadBytes > maxFile {
		maxFile = cfg.MaxUploadBytes
	}
	maxBody := maxFile + (1 << 20) // multipart overhead
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "upload exceeds the maximum size")
			return
		}
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "expected multipart/form-data with a file field")
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	siteID := strings.TrimSpace(r.FormValue("site_id"))
	category := strings.TrimSpace(r.FormValue("category"))
	pack := strings.TrimSpace(r.FormValue("pack"))
	label := strings.TrimSpace(r.FormValue("label"))
	if siteID == "" {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "field 'site_id' is required")
		return
	}
	ctx := r.Context()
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
	file, header, err := r.FormFile("file")
	if err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "field 'file' is required")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxFile+1))
	if err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "could not read uploaded file")
		return
	}
	if int64(len(data)) > maxFile {
		middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "upload exceeds the maximum size")
		return
	}
	if len(data) == 0 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "uploaded file is empty")
		return
	}
	filename := header.Filename

	if isZipContent(data, filename) {
		if int64(len(data)) > cfg.MaxZipBytes {
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "ZIP archive exceeds the maximum size")
			return
		}
		res, ierr := h.Assets.ImportZip(ctx, siteID, category, pack, data)
		if ierr != nil {
			switch {
			case errors.Is(ierr, assets.ErrTooLarge):
				middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "ZIP archive exceeds the maximum size")
			case errors.Is(ierr, assets.ErrInvalidArchive), errors.Is(ierr, assets.ErrInvalidCategory):
				middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", ierr.Error())
			default:
				h.Log.Error("zip import failed", "error", ierr)
				middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			}
			return
		}
		if len(res.Imported) == 0 {
			middleware.WriteErrorDetails(w, http.StatusUnprocessableEntity, "no_valid_assets",
				"the archive did not contain any importable images",
				map[string]any{"skipped": res.Skipped, "errors": res.Errors})
			return
		}
		h.audit(ctx, siteID, "assets.imported", "info", "ZIP collection imported", map[string]any{
			"imported": len(res.Imported), "skipped": res.Skipped, "pack": pack,
		})
		middleware.WriteJSON(w, http.StatusCreated, map[string]any{
			"imported": len(res.Imported), "skipped": res.Skipped,
			"assets": toAssetJSONList(res.Imported), "errors": res.Errors,
		})
		return
	}

	asset, ierr := h.Assets.ImportImage(ctx, siteID, category, pack, label, filename, data)
	if ierr != nil {
		switch {
		case errors.Is(ierr, assets.ErrTooLarge):
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "image exceeds the maximum size")
		case errors.Is(ierr, assets.ErrUnsupportedMedia):
			middleware.WriteError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "only JPEG, PNG and WebP images are allowed")
		case errors.Is(ierr, assets.ErrDimensionTooLarge):
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", ierr.Error())
		case errors.Is(ierr, assets.ErrInvalidImage):
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "image could not be decoded")
		case errors.Is(ierr, assets.ErrInvalidCategory):
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "invalid category")
		case errors.Is(ierr, assets.ErrQuotaExceeded):
			middleware.WriteError(w, http.StatusUnprocessableEntity, "quota_exceeded", "site asset quota exceeded")
		case errors.Is(ierr, assets.ErrDuplicate):
			middleware.WriteError(w, http.StatusConflict, "duplicate_asset", "an identical asset already exists for this site")
		default:
			h.Log.Error("asset import failed", "error", ierr)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		}
		return
	}
	h.audit(ctx, siteID, "asset.uploaded", "info", "image uploaded", map[string]any{
		"asset_id": asset.ID, "category": asset.Category, "mime": asset.MIME,
	})
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{
		"imported": 1, "skipped": 0, "assets": []assetJSON{toAssetJSON(*asset)}, "errors": []any{},
	})
}

// DeleteAsset handles DELETE /api/v1/admin/assets/{id}?site_id=...
func (h *Handler) DeleteAsset(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	id := r.PathValue("id")
	siteID := strings.TrimSpace(r.URL.Query().Get("site_id"))
	if siteID == "" {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "query parameter 'site_id' is required")
		return
	}
	ctx := r.Context()
	if site, serr := h.Store.GetSite(ctx, siteID); serr == nil && site.Internal {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "site not found")
		return
	} else if serr != nil && !errors.Is(serr, storage.ErrNotFound) {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	asset, err := h.Store.GetAsset(ctx, id)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "asset not found")
			return
		}
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	if asset.SiteID == nil {
		middleware.WriteError(w, http.StatusForbidden, "builtin_asset_readonly", "built-in assets cannot be deleted")
		return
	}
	if *asset.SiteID != siteID {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "asset not found")
		return
	}
	if err := h.Assets.Delete(ctx, siteID, id); err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "asset not found")
			return
		}
		h.Log.Error("delete asset failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(ctx, siteID, "asset.deleted", "info", "asset deleted", map[string]any{"asset_id": id})
	w.WriteHeader(http.StatusNoContent)
}
