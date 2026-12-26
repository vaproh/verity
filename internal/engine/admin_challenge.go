package engine

import (
	"context"
	"errors"
	"strings"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

const (
	// AdminLoginAction is the challenge action required for admin sign-in
	// verification tokens.
	AdminLoginAction = "admin_login"
	// MetaAdminLoginSiteID is the meta key holding the hidden internal site id
	// used for admin sign-in challenges.
	MetaAdminLoginSiteID = "admin_login_site_id"
)

// VerifyAdminLoginToken validates and atomically consumes a verification token
// issued for the hidden admin sign-in site with action "admin_login". Tokens
// are looked up by hash and bound server-side to the internal site; client
// claims are never trusted. Any invalid, expired, replayed, wrong-site or
// wrong-action token returns engine.ErrInvalidAdminChallenge.
func (e *Engine) VerifyAdminLoginToken(ctx context.Context, rawToken, ipHash string) error {
	if strings.TrimSpace(rawToken) == "" {
		return ErrInvalidAdminChallenge
	}
	siteID, err := e.store.GetMeta(ctx, MetaAdminLoginSiteID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return ErrInvalidAdminChallenge
		}
		e.log.Error("admin challenge site lookup failed", "error", err)
		return err
	}
	siteID = strings.TrimSpace(siteID)
	if siteID == "" {
		return ErrInvalidAdminChallenge
	}
	site, err := e.store.GetSite(ctx, siteID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return ErrInvalidAdminChallenge
		}
		e.log.Error("admin challenge site load failed", "error", err)
		return err
	}
	if !site.Internal {
		return ErrInvalidAdminChallenge
	}

	now := e.now().UTC()
	res, err := e.store.ConsumeToken(ctx, token.Hash(rawToken), siteID, now, ipHash)
	if err != nil {
		e.log.Error("admin challenge token consume failed", "error", err)
		return err
	}
	switch res.Status {
	case storage.ConsumeOK:
		if res.Token == nil || res.Token.SiteID != siteID || res.Token.Action != AdminLoginAction {
			e.audit(ctx, siteID, "system", "token.invalid", "warn", "invalid admin sign-in token", map[string]any{
				"reason": "wrong_action",
			})
			return ErrInvalidAdminChallenge
		}
		e.audit(ctx, siteID, "system", "token.consumed", "info", "admin sign-in verification token redeemed", map[string]any{
			"token_id": res.Token.ID, "challenge_id": res.Token.ChallengeID, "action": res.Token.Action,
		})
		return nil
	case storage.ConsumeAlreadyUsed:
		e.event(ctx, domain.ScopeTokenReuse, ipHash, siteID, "token_id="+tokenID(res.Token))
		e.audit(ctx, siteID, "system", "token.reuse", "warn", "admin sign-in token reuse attempt", map[string]any{
			"token_id": tokenID(res.Token),
		})
		return ErrInvalidAdminChallenge
	default:
		e.audit(ctx, siteID, "system", "token.invalid", "warn", "invalid admin sign-in token", map[string]any{
			"reason": "not_found_wrong_site_or_expired",
		})
		return ErrInvalidAdminChallenge
	}
}
