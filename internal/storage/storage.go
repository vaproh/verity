// Package storage defines the persistence contract used by the engine,
// asset service and HTTP API. The only implementation is the SQLite store.
package storage

import (
	"context"
	"errors"
	"time"

	"github.com/vaproh/verity/internal/domain"
)

var (
	ErrNotFound = errors.New("storage: not found")
	ErrConflict = errors.New("storage: conflict")
)

// ConsumeStatus is the outcome of an atomic verification token redemption.
type ConsumeStatus int

const (
	ConsumeOK ConsumeStatus = iota
	ConsumeNotFound
	ConsumeWrongSite
	ConsumeAlreadyUsed
	ConsumeExpired
)

// ConsumeResult describes a token redemption attempt. Token is filled whenever
// the token exists (even on failure) so callers can audit the attempt.
type ConsumeResult struct {
	Status ConsumeStatus
	Token  *domain.VerificationToken
}

// AssetFilter selects assets for admin listings.
type AssetFilter struct {
	SiteID   string
	Scope    string // "all" (default), "builtin" or "site"
	Category string
	Query    string // case-insensitive substring on label, pack or category
	Limit    int
	Offset   int
}

// SiteStats24h are the small per-site counters shown on the sites page.
type SiteStats24h struct {
	Requests24h int `json:"requests_24h"`
	Verified24h int `json:"verified_24h"`
	Passive24h  int `json:"passive_24h"`
}

// ArenaStats are the coarse, anonymised aggregate counters returned by the
// public Arena stats endpoint. Counts cover one time window and exclude the
// internal admin sign-in site.
//
// Definitions (see sqlite.PublicArenaStats):
//   - ChallengesCreated: challenges created in the window (all providers).
//   - ChallengesVerified: non-passive challenges verified in the window.
//   - TokensVerified: verification tokens consumed in the window.
//   - Blocked: risk.blocked audit events in the window.
//   - AgentBlocked: agent.blocked audit events in the window.
//   - AgentLimited: agent.policy_decision events with access=limited.
//   - IntegrityHits: integrity.canary_hit audit events in the window.
type ArenaStats struct {
	ChallengesCreated  int
	ChallengesVerified int
	TokensVerified     int
	Blocked            int
	AgentBlocked       int
	AgentLimited       int
	IntegrityHits      int
}

// Store is the full persistence contract. Implementations must be safe for
// concurrent use and must enforce the atomic semantics documented per method.
type Store interface {
	Ping(ctx context.Context) error
	Close() error

	// Meta stores small internal values (server secret, admin password hash).
	GetMeta(ctx context.Context, key string) (string, error)
	SetMeta(ctx context.Context, key, value string) error

	// --- Sites ---

	// CreateSite inserts the site, its config and its first key in one transaction.
	CreateSite(ctx context.Context, site *domain.Site, cfg *domain.SiteConfig, key *domain.SiteKey) error
	GetSite(ctx context.Context, id string) (*domain.Site, error)
	GetSiteWithConfig(ctx context.Context, id string) (*domain.Site, *domain.SiteConfig, error)
	ListSites(ctx context.Context) ([]domain.Site, error)
	// UpdateSite updates the name (if non-nil) and/or replaces the config (if non-nil).
	UpdateSite(ctx context.Context, id string, name *string, cfg *domain.SiteConfig, now time.Time) (*domain.Site, error)
	// UpdateSiteConfig replaces a site's configuration without changing its
	// name; unlike UpdateSite it also works for hidden internal sites (used to
	// upgrade the admin sign-in site's risk policy).
	UpdateSiteConfig(ctx context.Context, id string, cfg *domain.SiteConfig, now time.Time) error
	// DeleteSite removes the site; keys, config, sessions, challenges, tokens and
	// uploaded asset rows cascade. Built-in assets (site_id NULL) are untouched.
	DeleteSite(ctx context.Context, id string) error

	// --- Keys ---

	ListKeys(ctx context.Context, siteID string) ([]domain.SiteKey, error)
	// RotateKeys revokes all active keys of the site and inserts key, in one
	// transaction. It returns the number of revoked keys.
	RotateKeys(ctx context.Context, siteID string, key *domain.SiteKey, now time.Time) (revoked int, err error)
	// FindSiteByPublicKey resolves an active (non-revoked) public key.
	FindSiteByPublicKey(ctx context.Context, publicKey string) (*domain.Site, *domain.SiteConfig, error)
	// FindSiteBySecretHash resolves an active secret key hash.
	FindSiteBySecretHash(ctx context.Context, secretHash string) (*domain.Site, error)

	// --- Sessions ---

	CreateSession(ctx context.Context, s *domain.Session) error
	// GetSessionByTokenHash returns the session even if expired; callers compare ExpiresAt.
	GetSessionByTokenHash(ctx context.Context, hash string) (*domain.Session, error)
	TouchSession(ctx context.Context, id string, now time.Time) error
	// IncrementSessionCounters adds deltas to verified/challenge/failed counters.
	IncrementSessionCounters(ctx context.Context, id string, verified, challenge, failed int) error
	// SessionStatsSince returns challenge creations and failed verification
	// attempts for the session at or after the given time.
	SessionStatsSince(ctx context.Context, sessionID string, since time.Time) (domain.SessionStats, error)

	// --- Challenges ---

	// CreateChallenge inserts a challenge with state CREATED.
	CreateChallenge(ctx context.Context, ch *domain.Challenge) error
	GetChallenge(ctx context.Context, id string) (*domain.Challenge, error)
	// MarkChallengeIssued transitions CREATED → ISSUED and sets issued_at.
	MarkChallengeIssued(ctx context.Context, id string, now time.Time) error
	// ExpireChallengeIfOpen transitions CREATED, ISSUED or FAILED → EXPIRED if
	// the challenge is past its expiry. Returns true when a row changed.
	// Callers normally check expiry; the SQL also guards on expires_at <= now.
	ExpireChallengeIfOpen(ctx context.Context, id string, now time.Time) (bool, error)
	// ExpireChallenge transitions an open challenge to EXPIRED unconditionally
	// (used after a failed verify attempt ran out of time). Returns true if changed.
	ExpireChallenge(ctx context.Context, id string, now time.Time) (bool, error)
	// BeginChallengeVerify atomically transitions ISSUED or FAILED → VERIFYING,
	// increments attempts and sets verify_started_at. It only succeeds when
	// attempts+1 <= max_attempts, the challenge is not expired (expires_at > now)
	// and the current state allows verification. Returns false otherwise.
	BeginChallengeVerify(ctx context.Context, id string, now time.Time) (bool, error)
	// AbortChallengeVerify releases a VERIFYING challenge whose verifier never
	// finished, moving it to FAILED (or EXHAUSTED when no attempts remain).
	AbortChallengeVerify(ctx context.Context, id string, now time.Time) (bool, error)
	// FailChallengeVerify transitions VERIFYING → FAILED (or EXHAUSTED when
	// exhausted is true), records the failure and updates session counters.
	FailChallengeVerify(ctx context.Context, id string, now time.Time, exhausted bool) error
	// CompleteChallengeVerify atomically transitions VERIFYING → VERIFIED,
	// stores verify_ms, inserts tok (verification token), updates the challenge
	// risk columns if changed and increments the session verified counter.
	// Returns an error if the challenge is not in VERIFYING state.
	CompleteChallengeVerify(ctx context.Context, ch *domain.Challenge, tok *domain.VerificationToken, now time.Time, verifyMS int) error
	// CompletePassiveChallenge runs the whole passive lifecycle atomically:
	// the challenge (inserted as CREATED) goes CREATED → ISSUED → VERIFYING →
	// VERIFIED and tok is inserted, in one transaction.
	CompletePassiveChallenge(ctx context.Context, ch *domain.Challenge, tok *domain.VerificationToken, now time.Time) error

	// CreateIssuedChallenge is the single-transaction fast path for issuing a
	// challenge: it optionally inserts newSession (when non-nil), inserts ch
	// (CREATED → ISSUED with issued_at set), increments the session's
	// challenge_count and last_seen_at, and inserts audits. ch.SessionID must
	// reference newSession.ID or an existing session.
	CreateIssuedChallenge(ctx context.Context, newSession *domain.Session, ch *domain.Challenge, audits []*domain.AuditLog, now time.Time) error
	// CreatePassiveVerification is the single-transaction fast path for passive
	// approval: it optionally inserts newSession (when non-nil), inserts ch and
	// completes CREATED → ISSUED → VERIFIED, inserts tok, increments the
	// session's verified/challenge counters and last_seen_at, and inserts audits.
	CreatePassiveVerification(ctx context.Context, newSession *domain.Session, ch *domain.Challenge, tok *domain.VerificationToken, audits []*domain.AuditLog, now time.Time) error

	// --- Tokens ---

	// ConsumeToken atomically consumes the token identified by tokenHash for
	// siteID: UPDATE ... WHERE token_hash=? AND site_id=? AND consumed_at IS NULL
	// AND expires_at > now. Exactly one concurrent caller can succeed.
	ConsumeToken(ctx context.Context, tokenHash, siteID string, now time.Time, ipHash string) (ConsumeResult, error)

	// --- Assets ---

	// SeedBuiltinAssets inserts built-in assets whose ID does not exist yet and
	// returns how many were inserted.
	SeedBuiltinAssets(ctx context.Context, assets []domain.Asset) (int, error)
	// CreateAsset inserts an asset; returns ErrConflict if the same digest
	// already exists for the same owner (site or built-in).
	CreateAsset(ctx context.Context, a *domain.Asset) error
	GetAsset(ctx context.Context, id string) (*domain.Asset, error)
	// DeleteAsset deletes an asset owned by siteID. Returns ErrNotFound when the
	// asset does not exist, belongs to another site, or is built-in.
	DeleteAsset(ctx context.Context, id, siteID string) error
	SetAssetDigest(ctx context.Context, id, digest string) error
	ListAssets(ctx context.Context, f AssetFilter) (assets []domain.Asset, total int, err error)
	CountSiteAssets(ctx context.Context, siteID string) (int, error)
	// PickAssets returns up to limit random assets available to the site (built-in
	// assets plus that site's uploads), filtered by categories and packs when
	// non-empty. Assets uploaded by the site are preferred when at least limit
	// matching assets exist.
	PickAssets(ctx context.Context, siteID string, categories, packs []string, limit int) ([]domain.Asset, error)
	// AssetCategories returns categories that have at least one asset available to
	// the site (restricted to packs when non-empty).
	AssetCategories(ctx context.Context, siteID string, packs []string) ([]string, error)
	// AssetPacks returns distinct non-empty pack names available to the site
	// (built-in packs plus the site's uploads), sorted.
	AssetPacks(ctx context.Context, siteID string) ([]string, error)

	// --- Hardening: tickets, budgets, traffic modes, integrity markers ---
	// UseTicket atomically marks a one-time ticket id as consumed. It returns
	// false when the ticket was already used.
	UseTicket(ctx context.Context, id string, expiresAt, now time.Time) (bool, error)
	// IncrementUsage atomically increments the counter for key in the window
	// starting at windowStart and returns the new count.
	IncrementUsage(ctx context.Context, key string, windowStart, now time.Time) (int, error)
	GetSiteTraffic(ctx context.Context, siteID string) (mode string, manual bool, err error)
	SetSiteTraffic(ctx context.Context, siteID, mode string, manual bool, now time.Time) error
	CreateIntegrityMarker(ctx context.Context, m *domain.IntegrityMarker) error
	ListIntegrityMarkers(ctx context.Context, siteID string) ([]domain.IntegrityMarker, error)
	DeleteIntegrityMarker(ctx context.Context, siteID, id string) error
	GetIntegrityByToken(ctx context.Context, token string) (*domain.IntegrityMarker, error)
	RecordIntegrityHit(ctx context.Context, id string, now time.Time) (int, error)
	ClientState(ctx context.Context, siteID, clientHash string) (string, error)
	SetClientState(ctx context.Context, siteID, clientHash, state string, now time.Time) error
	// AgentOutcomeCounts returns 24h audit counts keyed blocked, limited,
	// challenged, allowed for a site.
	AgentOutcomeCounts(ctx context.Context, siteID string, since time.Time) (map[string]int, error)

	// --- Audit, events, analytics ---

	// InsertAudit appends an audit log entry. Empty TS defaults to time.Now().
	InsertAudit(ctx context.Context, e *domain.AuditLog) error
	// ListAudit returns the newest entries first. Empty siteID/event means no filter.
	ListAudit(ctx context.Context, siteID, event string, limit int) ([]domain.AuditLog, error)
	// InsertAudits inserts several audit entries in one transaction.
	InsertAudits(ctx context.Context, entries []*domain.AuditLog) error
	InsertRateLimitEvent(ctx context.Context, ev *domain.RateLimitEvent) error
	// CountEventsSince counts recorded events matching scope (required), bucketKey
	// (optional when empty) and siteID (optional when empty) at or after since.
	CountEventsSince(ctx context.Context, scope, bucketKey, siteID string, since time.Time) (int, error)
	// RiskDecisions returns the most recent risk.decision audit entries parsed
	// into RiskDecision values, newest first.
	RiskDecisions(ctx context.Context, siteID string, limit int) ([]domain.RiskDecision, error)
	// Analytics aggregates the requested time window. siteID "" means all sites.
	// fromMs/toMs are Unix milliseconds; interval is "hour" or "day".
	Analytics(ctx context.Context, siteID string, fromMs, toMs int64, interval string) (*domain.Analytics, error)
	// SiteStats24h returns the 24-hour counters for the sites page.
	SiteStats24h(ctx context.Context, siteID string, now time.Time) (SiteStats24h, error)
	// PublicArenaStats returns coarse aggregate counters at or after since
	// (Unix-ms timestamps, no per-site or visitor detail).
	PublicArenaStats(ctx context.Context, since time.Time) (ArenaStats, error)
	// Cleanup removes expired data older than the retention window: challenges
	// older than retentionDays, unreferenced expired sessions, verification
	// tokens that expired more than 24h ago, audit logs older than retentionDays,
	// rate limit events older than 7 days, and open challenges that expired more
	// than 24h ago.
	Cleanup(ctx context.Context, now time.Time, retentionDays int) error

	// --- Platform: API keys, webhooks, share links, accounts, form proxy ---

	CreateAPIKey(ctx context.Context, k *domain.AdminAPIKey) error
	ListAPIKeys(ctx context.Context) ([]domain.AdminAPIKey, error)
	GetAPIKeyByHash(ctx context.Context, tokenHash string) (*domain.AdminAPIKey, error)
	TouchAPIKey(ctx context.Context, id string, now time.Time) error
	RevokeAPIKey(ctx context.Context, id string, now time.Time) (bool, error)

	CreateWebhook(ctx context.Context, w *domain.Webhook) error
	// ListWebhooks returns all webhooks when siteID is empty.
	ListWebhooks(ctx context.Context, siteID string) ([]domain.Webhook, error)
	UpdateWebhook(ctx context.Context, id string, enabled *bool, events []string) (*domain.Webhook, error)
	DeleteWebhook(ctx context.Context, id string) (bool, error)

	CreateShareLink(ctx context.Context, l *domain.ShareLink) error
	// ListShareLinks returns all links when siteID is empty.
	ListShareLinks(ctx context.Context, siteID string) ([]domain.ShareLink, error)
	GetShareLinkByHash(ctx context.Context, tokenHash string) (*domain.ShareLink, error)
	DeleteShareLink(ctx context.Context, id string) (bool, error)

	// UpsertAccount inserts or refreshes the account record keyed by
	// (site_id, account_hash) and returns the stored row.
	UpsertAccount(ctx context.Context, a *domain.Account) (*domain.Account, error)
	ListAccounts(ctx context.Context, siteID string) ([]domain.Account, error)

	GetFormDestination(ctx context.Context, siteID string) (*domain.FormDestination, error)
	SetFormDestination(ctx context.Context, d *domain.FormDestination) error
	DeleteFormDestination(ctx context.Context, siteID string) (bool, error)
}

// CryptoMigrator is implemented by stores that can perform the v2 -> v3
// cryptographic cutover: rotate the installation secret, invalidate legacy
// sessions/tokens/tickets/client identities and revoke old site keys.
type CryptoMigrator interface {
	MigrateCryptoV3(ctx context.Context) error
}
