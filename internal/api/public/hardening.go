package public

import (
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/vaproh/verity/internal/engine"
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
		ip := h.IP.Resolve(r)
		if !h.Engine.AllowCanaryHit(ip, time.Now().UTC()) {
			http.NotFound(w, r)
			return
		}
		if _, _, err := h.Engine.RecordIntegrityHit(r.Context(), t, ip); errors.Is(err, storage.ErrNotFound) {
			if perr := h.Engine.RecordPublicIntegrityHit(r.Context(), t, ip); perr != nil && !errors.Is(perr, engine.ErrNotPublicMarker) {
				h.Log.Error("public integrity hit failed", "error", perr)
			}
		} else if err != nil {
			h.Log.Error("integrity hit failed", "error", err)
		}
	}
	http.NotFound(w, r)
}
