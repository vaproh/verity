package public

import (
	"errors"
	"net/http"
	"regexp"

	"github.com/vaproh/verity/internal/storage"
)

var canaryTokenRe = regexp.MustCompile(`^vc_[A-Za-z0-9_-]{12,64}$`)

// Canary serves /c/{token}. Every request records an integrity hit when the
// token is valid, then returns a generic 404 so markers are indistinguishable
// from unknown pages to scanners.
func (h *Handler) Canary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	t := r.PathValue("token")
	if canaryTokenRe.MatchString(t) && h.Engine != nil {
		if _, _, err := h.Engine.RecordIntegrityHit(r.Context(), t, h.IP.Resolve(r)); err != nil && !errors.Is(err, storage.ErrNotFound) {
			h.Log.Error("integrity hit failed", "error", err)
		}
	}
	http.NotFound(w, r)
}
