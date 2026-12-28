package public

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/gatedevice"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

type gateDeviceLookup interface {
	GetGateDeviceByTokenHash(ctx context.Context, hash string) (*domain.GateDevice, error)
	TouchGateDevice(ctx context.Context, id string, now time.Time) error
}

// GateDeviceCheck handles POST /api/v1/gate/device-check. It is called by
// verity-gate to validate that a signed device passport has not been revoked.
// The token itself is the capability; only a boolean is returned.
func (h *Handler) GateDeviceCheck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	secret := strings.TrimSpace(h.Cfg.Gate.DeviceSecret)
	if len(secret) < 32 {
		middleware.WriteError(w, http.StatusServiceUnavailable, "gate_unavailable", "device passport validation is not configured")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	now := time.Now().UTC()
	view := struct {
		Active bool `json:"active"`
	}{}
	payload, ok := gatedevice.Verify(secret, req.Token, now)
	if !ok {
		middleware.WriteJSON(w, http.StatusOK, view)
		return
	}
	st, ok := h.Store.(gateDeviceLookup)
	if !ok {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "device store unavailable")
		return
	}
	d, err := st.GetGateDeviceByTokenHash(r.Context(), token.Hash(req.Token))
	if err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			h.Log.Error("device check lookup failed", "error", err)
		}
		middleware.WriteJSON(w, http.StatusOK, view)
		return
	}
	if d.RevokedAt != nil || !d.ExpiresAt.After(now) || d.ID != payload.ID || d.Host != payload.Host || d.Mode != payload.Mode {
		middleware.WriteJSON(w, http.StatusOK, view)
		return
	}
	if err := st.TouchGateDevice(r.Context(), d.ID, now); err != nil {
		h.Log.Error("device check touch failed", "error", err)
	}
	view.Active = true
	middleware.WriteJSON(w, http.StatusOK, view)
}
