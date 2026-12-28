package admin

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/gatedevice"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

type gateDeviceStore interface {
	ListGateDevices(ctx context.Context) ([]domain.GateDevice, error)
	CreateGateDevice(ctx context.Context, d *domain.GateDevice) error
	GetGateDeviceByTokenHash(ctx context.Context, hash string) (*domain.GateDevice, error)
	RevokeGateDevice(ctx context.Context, id string, now time.Time) (*domain.GateDevice, error)
}

type gateDeviceView struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	Host       string     `json:"host"`
	Mode       string     `json:"mode"`
	Credential string     `json:"credential"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	LastSeenAt *time.Time `json:"last_seen_at"`
}

func (h *Handler) gateStore() (gateDeviceStore, bool) {
	st, ok := h.Store.(gateDeviceStore)
	return st, ok
}

func gateDeviceViewOf(d domain.GateDevice, now time.Time) gateDeviceView {
	cred := ""
	if d.RevokedAt == nil && d.ExpiresAt.After(now) {
		cred = gatedevice.Credential(d.Host, d.Token, d.Mode)
	}
	return gateDeviceView{
		ID: d.ID, Label: d.Label, Host: d.Host, Mode: d.Mode, Credential: cred,
		CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt, RevokedAt: d.RevokedAt, LastSeenAt: d.LastSeenAt,
	}
}

func requireFullAdmin(w http.ResponseWriter, s *adminSession) bool {
	if s != nil && s.Scope != "" && s.Scope != "full" {
		middleware.WriteError(w, http.StatusForbidden, "scope_forbidden", "admin API key scope does not allow device management")
		return false
	}
	return true
}

// ListDevices handles GET /api/v1/admin/devices.
func (h *Handler) ListDevices(w http.ResponseWriter, r *http.Request, s *adminSession) {
	if !requireFullAdmin(w, s) {
		return
	}
	st, ok := h.gateStore()
	if !ok {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "device store unavailable")
		return
	}
	devices, err := st.ListGateDevices(r.Context())
	if err != nil {
		h.Log.Error("list devices failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	now := h.now().UTC()
	out := make([]gateDeviceView, 0, len(devices))
	for _, d := range devices {
		out = append(out, gateDeviceViewOf(d, now))
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"devices": out})
}

// CreateDevice handles POST /api/v1/admin/devices.
func (h *Handler) CreateDevice(w http.ResponseWriter, r *http.Request, s *adminSession) {
	if !requireFullAdmin(w, s) {
		return
	}
	st, ok := h.gateStore()
	if !ok {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "device store unavailable")
		return
	}
	secret := strings.TrimSpace(h.Cfg.Gate.DeviceSecret)
	if len(secret) < 32 {
		middleware.WriteError(w, http.StatusServiceUnavailable, "devices_unavailable", "device enrollment requires gate.device_secret to be configured")
		return
	}
	var req struct {
		Label       string `json:"label"`
		Host        string `json:"host"`
		Mode        string `json:"mode"`
		ExpiresDays int    `json:"expires_days"`
	}
	if err := middleware.DecodeJSON(r, 8<<10, &req); err != nil {
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" || len([]rune(label)) > 64 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "label must be between 1 and 64 characters")
		return
	}
	for _, c := range label {
		if unicode.IsControl(c) {
			middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "label must not contain control characters")
			return
		}
	}
	host := strings.ToLower(strings.TrimSpace(req.Host))
	if host == "" || len(host) > 253 || !hostnameRe.MatchString(host) {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "host must be a hostname like media.example.com (no scheme, port or path)")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "url" && mode != "header" {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "mode must be url or header")
		return
	}
	if req.ExpiresDays < 1 || req.ExpiresDays > 3650 {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "expires_days must be between 1 and 3650")
		return
	}
	now := h.now().UTC()
	d := domain.GateDevice{
		ID: token.NewID("dev", 12), Label: label, Host: host, Mode: mode,
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(req.ExpiresDays) * 24 * time.Hour),
	}
	tok, err := gatedevice.Sign(secret, gatedevice.Payload{ID: d.ID, Host: host, Label: label, Exp: d.ExpiresAt.Unix(), Mode: mode})
	if err != nil {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	d.Token = tok
	d.TokenHash = token.Hash(tok)
	if err := st.CreateGateDevice(r.Context(), &d); err != nil {
		h.Log.Error("create device failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), "", "gate.device.created", "info", "app device passport created", map[string]any{
		"device_id": d.ID, "host": d.Host, "mode": d.Mode, "expires_at": d.ExpiresAt,
	})
	middleware.WriteJSON(w, http.StatusCreated, map[string]any{"device": gateDeviceViewOf(d, now)})
}

// RevokeDevice handles DELETE /api/v1/admin/devices/{id}.
func (h *Handler) RevokeDevice(w http.ResponseWriter, r *http.Request, s *adminSession) {
	if !requireFullAdmin(w, s) {
		return
	}
	st, ok := h.gateStore()
	if !ok {
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "device store unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	now := h.now().UTC()
	d, err := st.RevokeGateDevice(r.Context(), id, now)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			middleware.WriteError(w, http.StatusNotFound, "not_found", "device not found")
			return
		}
		h.Log.Error("revoke device failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	h.audit(r.Context(), "", "gate.device.revoked", "info", "app device passport revoked", map[string]any{"device_id": d.ID, "host": d.Host})
	middleware.WriteJSON(w, http.StatusOK, map[string]any{"device": gateDeviceViewOf(*d, now)})
}
