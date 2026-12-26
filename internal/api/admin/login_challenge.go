package admin

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/engine"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

const (
	metaLoginChallenge = "admin_login_challenge"
	metaLoginSiteID    = engine.MetaAdminLoginSiteID
	// adminLoginConfigPerMinute lightly rate-limits the public sign-in config.
	adminLoginConfigPerMinute = 60
)

func (h *Handler) loginChallengeFlag(ctx context.Context) (bool, error) {
	v, err := h.Store.GetMeta(ctx, metaLoginChallenge)
	if errors.Is(err, storage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return v == "1", nil
}

func (h *Handler) loginChallengeRequired(ctx context.Context) (bool, error) {
	return h.loginChallengeFlag(ctx)
}

func (h *Handler) loginChallengeSiteKey(ctx context.Context) (string, error) {
	siteID, err := h.Store.GetMeta(ctx, metaLoginSiteID)
	if errors.Is(err, storage.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	siteID = strings.TrimSpace(siteID)
	if siteID == "" {
		return "", nil
	}
	// Upgrade an internal site created before the strict sign-in policy was
	// introduced; this also covers deployments where the feature stayed on
	// across the upgrade (ensureLoginChallengeSite is not called for them).
	if site, cfg, serr := h.Store.GetSiteWithConfig(ctx, siteID); serr == nil && site.Internal && cfg != nil && applyAdminLoginPolicy(cfg) {
		if uerr := h.Store.UpdateSiteConfig(ctx, siteID, cfg, h.now()); uerr != nil {
			return "", uerr
		}
	}
	keys, err := h.Store.ListKeys(ctx, siteID)
	if errors.Is(err, storage.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if k := activeKey(keys); k != nil {
		return k.PublicKey, nil
	}
	return "", nil
}

// ensureLoginChallengeSite returns the hidden internal site used for admin
// sign-in challenges, creating it with a fresh key pair on first use.
// adminLoginThresholds force a fresh admin sign-in through an interactive
// challenge: only a score of 0 (a returning verified session) is passive, a
// score of 1 gets silent PoW, scores 2-8 get the interactive order (clean
// browsers score 8), and higher scores get a strong challenge or a block at
// 90+. Default thresholds would let a clean browser-shaped script collect a
// passive token and weaken the sign-in gate.
var adminLoginThresholds = domain.RiskThresholds{PassiveApprove: 1, Monitor: 2, Challenge: 9, Strong: 90}

// applyAdminLoginPolicy pins the internal sign-in site to adminLoginThresholds.
func applyAdminLoginPolicy(cfg *domain.SiteConfig) bool {
	if cfg.Challenge.PassiveApproval && cfg.Risk.Thresholds == adminLoginThresholds {
		return false
	}
	cfg.Challenge.PassiveApproval = true
	cfg.Risk.Thresholds = adminLoginThresholds
	return true
}

func (h *Handler) ensureLoginChallengeSite(ctx context.Context, now time.Time) (siteID, publicKey string, err error) {
	if existing, gerr := h.Store.GetMeta(ctx, metaLoginSiteID); gerr == nil && strings.TrimSpace(existing) != "" {
		existing = strings.TrimSpace(existing)
		if site, cfg, serr := h.Store.GetSiteWithConfig(ctx, existing); serr == nil && site.Internal && cfg != nil {
			if applyAdminLoginPolicy(cfg) {
				if uerr := h.Store.UpdateSiteConfig(ctx, existing, cfg, now); uerr != nil {
					return "", "", uerr
				}
			}
			if keys, kerr := h.Store.ListKeys(ctx, existing); kerr == nil {
				if k := activeKey(keys); k != nil {
					return existing, k.PublicKey, nil
				}
			}
		} else if serr != nil && !errors.Is(serr, storage.ErrNotFound) {
			return "", "", serr
		}
	}
	kp, err := token.NewKeyPair()
	if err != nil {
		return "", "", err
	}
	id := token.NewID(token.PrefixSite, token.IDBytes)
	site := &domain.Site{
		ID: id, Name: "Admin sign-in verification " + strings.TrimPrefix(id, "site_"),
		Internal: true, CreatedAt: now, UpdatedAt: now,
	}
	cfg := domain.DefaultSiteConfig()
	applyAdminLoginPolicy(&cfg)
	key := &domain.SiteKey{ID: kp.KeyID, SiteID: id, PublicKey: kp.PublicKey, SecretHash: kp.SecretHash, CreatedAt: now}
	if err := h.Store.CreateSite(ctx, site, &cfg, key); err != nil {
		return "", "", err
	}
	if err := h.Store.SetMeta(ctx, metaLoginSiteID, id); err != nil {
		return "", "", err
	}
	return id, kp.PublicKey, nil
}

// LoginConfig handles GET /api/v1/admin/login/config. It is unauthenticated
// and exposes only whether a sign-in challenge is required and the public
// sitekey the widget needs.
func (h *Handler) LoginConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	now := h.now()
	ipHash := h.Engine.HashIP(h.IP.Resolve(r))
	if ok, retry := h.limiter.Allow("admin:loginconfig:"+ipHash, adminLoginConfigPerMinute, now); !ok {
		setRetryAfter(w, retry)
		middleware.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}
	enabled, err := h.loginChallengeFlag(r.Context())
	if err != nil {
		h.Log.Error("login challenge config lookup failed", "error", err)
		middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	sitekey := ""
	if enabled {
		sitekey, err = h.loginChallengeSiteKey(r.Context())
		if err != nil {
			h.Log.Error("login challenge sitekey lookup failed", "error", err)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		if sitekey == "" {
			h.Log.Error("login challenge enabled without an internal sitekey")
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
	}
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"challenge_required": enabled,
		"sitekey":            sitekey,
	})
}

// SetLoginChallenge handles POST /api/v1/admin/security/login-challenge.
func (h *Handler) SetLoginChallenge(w http.ResponseWriter, r *http.Request, _ *adminSession) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := middleware.DecodeJSON(r, maxLoginBody, &req); err != nil {
		if errors.Is(err, middleware.ErrBodyTooLarge) {
			middleware.WriteError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
			return
		}
		middleware.WriteError(w, http.StatusBadRequest, "invalid_request", "invalid JSON body")
		return
	}
	if req.Enabled == nil {
		middleware.WriteError(w, http.StatusUnprocessableEntity, "validation_failed", "field 'enabled' is required")
		return
	}
	ctx := r.Context()
	now := h.now().UTC()
	enabled := *req.Enabled
	sitekey := ""
	if enabled {
		_, pub, err := h.ensureLoginChallengeSite(ctx, now)
		if err != nil {
			h.Log.Error("create admin login challenge site failed", "error", err)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
		sitekey = pub
		if err := h.Store.SetMeta(ctx, metaLoginChallenge, "1"); err != nil {
			h.Log.Error("enable admin login challenge failed", "error", err)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
	} else {
		if err := h.Store.SetMeta(ctx, metaLoginChallenge, "0"); err != nil {
			h.Log.Error("disable admin login challenge failed", "error", err)
			middleware.WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
			return
		}
	}
	h.audit(ctx, "", "admin.login_challenge_updated", "warn", "admin sign-in challenge updated", map[string]any{"enabled": enabled})
	middleware.WriteJSON(w, http.StatusOK, map[string]any{
		"login_challenge_enabled": enabled,
		"sitekey":                 sitekey,
	})
}
