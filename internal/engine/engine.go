// Package engine is the Verity orchestrator. It owns the challenge lifecycle,
// risk evaluation, adaptive provider selection, attempt limits and token
// issuance. It depends only on storage, providers, risk and token contracts —
// never on HTTP handlers, HTML or SQL.
package engine

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/geoip"
	"github.com/vaproh/verity/internal/installseed"
	"github.com/vaproh/verity/internal/netrep"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/providers"
	"github.com/vaproh/verity/internal/ratelimit"
	"github.com/vaproh/verity/internal/risk/collectors/network"
	riskengine "github.com/vaproh/verity/internal/risk/engine"
	"github.com/vaproh/verity/internal/risk/policies"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

const (
	// ChallengeTTL is how long a client has to solve an issued challenge.
	ChallengeTTL = 120 * time.Second
	// fastCompletion is the minimum plausible human solving time for an
	// interactive challenge; faster successful solves are flagged.
	fastCompletion   = 350 * time.Millisecond
	maxPoWDifficulty = 24
	maxAttSignedInt  = 10
)

var (
	actionRe   = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	hostnameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// Engine is the orchestrator. It is safe for concurrent use.
type Engine struct {
	cfg           *config.Config
	store         storage.Store
	registry      *providers.Registry
	limiter       *ratelimit.Limiter
	counter       *ratelimit.WindowCounter
	network       *network.Set
	seed          *installseed.Seed
	baseURL       string
	log           *slog.Logger
	now           func() time.Time
	sessionTTL    time.Duration
	tokenTTL      time.Duration
	challengeTTL  time.Duration
	traffic       *trafficTracker
	verifyCrawler func(id, ip string) bool
	geo           *geoip.DB

	// Audit entries are batched off the request path (see auditLoop). Call
	// FlushAudits in tests and Close on shutdown to drain the queue.
	auditCh     chan *domain.AuditLog
	auditFlush  chan chan struct{}
	auditDone   chan struct{}
	auditMu     sync.RWMutex
	auditClosed bool
	closeOnce   sync.Once

	webhookMu   sync.RWMutex
	webhookSink WebhookSink
	edgeMu      sync.Mutex
	edgeSigner  *pq.EdgeSigner
}

// New builds an engine and loads or creates the per-installation secret used
// for privacy-preserving IP hashing.
func New(ctx context.Context, cfg *config.Config, store storage.Store, registry *providers.Registry, netSet *network.Set, logger *slog.Logger) (*Engine, error) {
	if cfg == nil || store == nil || registry == nil {
		return nil, errors.New("engine: config, store and registry are required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	secret, err := loadServerSecret(ctx, store)
	if err != nil {
		return nil, fmt.Errorf("engine: server secret: %w", err)
	}
	seed, err := installseed.New(secret)
	if err != nil {
		return nil, fmt.Errorf("engine: seed: %w", err)
	}
	var geo *geoip.DB
	if strings.TrimSpace(cfg.Risk.Network.GeoIPFile) != "" {
		geo, err = geoip.LoadCSV(cfg.Risk.Network.GeoIPFile)
		if err != nil {
			return nil, fmt.Errorf("engine: load geoip: %w", err)
		}
	}
	eng := &Engine{
		cfg:           cfg,
		store:         store,
		registry:      registry,
		limiter:       ratelimit.NewLimiter(),
		counter:       ratelimit.NewWindowCounter(),
		network:       netSet,
		seed:          seed,
		baseURL:       cfg.BaseURL,
		log:           logger,
		now:           time.Now,
		sessionTTL:    time.Duration(cfg.Sessions.ExpirationSeconds) * time.Second,
		tokenTTL:      time.Duration(cfg.Tokens.ExpirationSeconds) * time.Second,
		challengeTTL:  ChallengeTTL,
		traffic:       newTrafficTracker(),
		verifyCrawler: netrep.VerifiedCrawler,
		geo:           geo,
		auditCh:       make(chan *domain.AuditLog, 8192),
		auditFlush:    make(chan chan struct{}),
		auditDone:     make(chan struct{}),
	}
	go eng.auditLoop()
	return eng, nil
}

func loadServerSecret(ctx context.Context, store storage.Store) ([]byte, error) {
	version, verr := store.GetMeta(ctx, "crypto_version")
	if verr != nil && !errors.Is(verr, storage.ErrNotFound) {
		return nil, verr
	}
	if version == "3" {
		v, err := store.GetMeta(ctx, "server_secret")
		if err != nil {
			return nil, err
		}
		b, decErr := base64.RawStdEncoding.DecodeString(v)
		if decErr != nil || len(b) < 48 {
			return nil, errors.New("stored server secret is invalid for crypto v3")
		}
		return b, nil
	}
	// First boot on a fresh database, or a v2 database being upgraded. An
	// existing v2 database has a server_secret but no crypto_version marker;
	// the cutover is deliberately breaking: rotate the install secret and
	// clear every credential issued under the old primitives.
	_, secErr := store.GetMeta(ctx, "server_secret")
	hasLegacySecret := secErr == nil
	if secErr != nil && !errors.Is(secErr, storage.ErrNotFound) {
		return nil, secErr
	}
	if hasLegacySecret {
		if m, ok := store.(storage.CryptoMigrator); ok {
			if err := m.MigrateCryptoV3(ctx); err != nil {
				return nil, fmt.Errorf("crypto v3 migration: %w", err)
			}
		}
	}
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	if err := store.SetMeta(ctx, "server_secret", base64.RawStdEncoding.EncodeToString(b)); err != nil {
		return nil, err
	}
	if err := store.SetMeta(ctx, "crypto_version", "3"); err != nil {
		return nil, err
	}
	return b, nil
}

// HashIP returns the keyed hash used to correlate requests without storing IPs.
func (e *Engine) HashIP(ip string) string {
	if ip == "" {
		return ""
	}
	return token.HMAC(e.seed.Key("ip-hash/v1"), "ip:"+bucketIP(ip))
}

// InstallAlias is the opaque per-installation route alias under /v/<alias>/.
// It is derived from the server secret and is public, not an access boundary.
func (e *Engine) InstallAlias() string { return e.seed.Alias() }

// StorageTag is the per-installation widget storage namespace (storage_tag).
func (e *Engine) StorageTag() string { return e.seed.StorageTag() }

// AccountHash returns the keyed, site-scoped pseudonym of an operator-supplied
// account identifier. Account ids (often PII) are never stored in plaintext.
func (e *Engine) AccountHash(siteID, accountID string) string {
	return token.HMAC(e.seed.Key("account/v1"), "account:"+siteID+":"+accountID)
}

// EdgeSigner returns the installation's ML-DSA-65 edge token signer, creating
// and persisting its seed on first use.
func (e *Engine) EdgeSigner(ctx context.Context) (*pq.EdgeSigner, error) {
	e.edgeMu.Lock()
	defer e.edgeMu.Unlock()
	if e.edgeSigner != nil {
		return e.edgeSigner, nil
	}
	seed, err := e.store.GetMeta(ctx, "edge_signing_seed")
	if err != nil && !errors.Is(err, storage.ErrNotFound) {
		return nil, err
	}
	if seed != "" {
		signer, serr := pq.NewEdgeSigner(seed)
		if serr != nil {
			return nil, serr
		}
		e.edgeSigner = signer
		return signer, nil
	}
	signer, enc, rerr := pq.NewRandomEdgeSigner()
	if rerr != nil {
		return nil, rerr
	}
	if err := e.store.SetMeta(ctx, "edge_signing_seed", enc); err != nil {
		return nil, err
	}
	e.edgeSigner = signer
	return signer, nil
}

// VerifyTokenIP checks the per-action remote IP binding of a verification token.
func (e *Engine) VerifyTokenIP(tok *domain.VerificationToken, remoteIP string) bool {
	if tok == nil {
		return false
	}
	switch tok.BindRemoteIP {
	case "exact":
		if strings.TrimSpace(remoteIP) == "" {
			return false
		}
		got := token.HMAC(e.seed.Key("remoteip-bind/v1"), "ipbind:exact:"+strings.TrimSpace(remoteIP))
		return subtle.ConstantTimeCompare([]byte(got), []byte(tok.RemoteIPHash)) == 1
	case "subnet":
		if strings.TrimSpace(remoteIP) == "" {
			return false
		}
		got := token.HMAC(e.seed.Key("remoteip-bind/v1"), "ipbind:subnet:"+prefixBucket(strings.TrimSpace(remoteIP)))
		return subtle.ConstantTimeCompare([]byte(got), []byte(tok.RemoteIPHash)) == 1
	default:
		return true
	}
}

// WebhookSink receives engine audit events that map to webhook event types.
type WebhookSink func(siteID, event string, data any)

// SetWebhookSink registers (or clears, with nil) the webhook event sink.
func (e *Engine) SetWebhookSink(sink WebhookSink) {
	e.webhookMu.Lock()
	e.webhookSink = sink
	e.webhookMu.Unlock()
}

func mapWebhookEvent(auditEvent string) string {
	switch auditEvent {
	case "risk.blocked":
		return "challenge.blocked"
	case "agent.blocked":
		return "agent.blocked"
	case "agent.policy_decision":
		return "agent.policy_decision"
	case "traffic.mode_changed":
		return "traffic.mode_changed"
	case "integrity.canary_hit":
		return "integrity.canary_hit"
	case "integrity.public_marker_hit":
		return "integrity.public_marker_hit"
	case "poison.hit":
		return "poison.hit"
	case "policy.match", "policy.decision":
		return "policy.match"
	default:
		return ""
	}
}

func (e *Engine) emitWebhook(siteID, auditEvent string, data any) {
	ev := mapWebhookEvent(auditEvent)
	if ev == "" {
		return
	}
	e.webhookMu.RLock()
	sink := e.webhookSink
	e.webhookMu.RUnlock()
	if sink != nil {
		sink(siteID, ev, data)
	}
}

// bucketIP normalizes an address for hashing and rate limiting. IPv6 clients
// usually control a whole /64, so every address in that prefix shares one
// bucket; IPv4 addresses are used as-is.
func bucketIP(ip string) string {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String()
	}
	return "v6:" + parsed.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// HTTPMeta is the server-observed request context passed by HTTP handlers.
type HTTPMeta struct {
	UserAgent     string
	Header        http.Header
	IP            string
	Host          string
	Scheme        string
	Origin        string
	CookieSession string
}

// CreateRequest is the input to CreateChallenge.
type CreateRequest struct {
	SiteKey       string
	Action        string
	Hostname      string
	PreferredType string
	Browser       domain.BrowserReport
	SessionToken  string
	ClientID      string
	Ticket        string
	TicketNonce   string
	Fingerprint   map[string]any
	HTTP          HTTPMeta
}

// CreateResponse is the result of CreateChallenge. Token is set when the
// policy chose passive approval; Challenge is set when interaction is needed.
type CreateResponse struct {
	Status       string // "challenge" or "verified"
	SessionToken string
	Challenge    *domain.PublicChallenge
	Token        string
	ExpiresAt    time.Time
	Report       domain.RiskReport
}

// VerifyRequest is the input to VerifyChallenge.
type VerifyRequest struct {
	ChallengeID  string
	SessionToken string
	Answer       json.RawMessage
	IP           string
	ClientID     string
}

// VerifyResponse is the outcome of a verification attempt.
type VerifyResponse struct {
	Status        string // "verified" or "failed"
	Token         string
	ExpiresAt     time.Time
	AttemptsLeft  int
	ChallengeType string
}

// SiteVerifyRequest is the input to SiteVerify.
type SiteVerifyRequest struct {
	Secret         string
	Response       string
	RemoteIP       string
	SiteHost       string
	ExpectedAction string
}

// SiteVerifyResult is the reCAPTCHA-style redemption response.
type AgentVerdict struct {
	Class    string `json:"class"`
	Crawler  string `json:"crawler,omitempty"`
	Verified bool   `json:"verified"`
}

type SiteVerifyResult struct {
	Success       bool          `json:"success"`
	SiteKey       string        `json:"sitekey,omitempty"`
	Action        string        `json:"action,omitempty"`
	Hostname      string        `json:"hostname,omitempty"`
	ChallengeTS   time.Time     `json:"challenge_ts,omitempty"`
	ChallengeType string        `json:"challenge_type,omitempty"`
	Assurance     int           `json:"assurance,omitempty"`
	Access        string        `json:"access,omitempty"`
	Agent         *AgentVerdict `json:"agent,omitempty"`
	ErrorCodes    []string      `json:"error-codes"`
}

func failSiteVerify(code string) *SiteVerifyResult {
	return &SiteVerifyResult{Success: false, ErrorCodes: []string{code}}
}

func (e *Engine) buildAudit(siteID, actor, event, level, message string, data any) *domain.AuditLog {
	raw := json.RawMessage("{}")
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			raw = b
		}
	}
	return &domain.AuditLog{
		TS: e.now(), SiteID: siteID, Actor: actor, Event: event,
		Level: level, Message: message, Data: raw,
	}
}

// audit enqueues an audit entry for the background batch writer. Audit rows
// are for administrator visibility and analytics, not authorization, so a
// short write delay is acceptable. If the queue is saturated the entry is
// written synchronously instead of being dropped.
func (e *Engine) audit(ctx context.Context, siteID, actor, event, level, message string, data any) {
	entry := e.buildAudit(siteID, actor, event, level, message, data)
	e.emitWebhook(siteID, event, data)
	e.auditMu.RLock()
	if !e.auditClosed {
		select {
		case e.auditCh <- entry:
			e.auditMu.RUnlock()
			return
		default:
		}
	}
	e.auditMu.RUnlock()
	// Queue saturated or engine closed: write synchronously instead of dropping.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := e.store.InsertAudit(wctx, entry); err != nil {
		e.log.Warn("audit insert failed", "event", event, "error", err)
	}
}

const (
	auditBatchSize  = 128
	auditBatchDelay = 20 * time.Millisecond
	// A VERIFYING challenge older than this is treated as abandoned (the
	// detached finish below takes at most 10s, so this only triggers after a
	// process crash or repeated database failure).
	staleVerifyAfter = 30 * time.Second
)

func (e *Engine) auditLoop() {
	batch := make([]*domain.AuditLog, 0, auditBatchSize)
	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer = nil
			timerC = nil
		}
	}
	flush := func() {
		if len(batch) == 0 {
			return
		}
		var err error
		for attempt := 0; attempt < 2; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err = e.store.InsertAudits(ctx, batch)
			cancel()
			if err == nil {
				break
			}
			if attempt == 0 {
				time.Sleep(50 * time.Millisecond)
			}
		}
		if err != nil {
			e.log.Warn("audit batch insert failed", "entries", len(batch), "error", err)
		}
		for i := range batch {
			batch[i] = nil
		}
		batch = batch[:0]
	}
	for {
		select {
		case entry, ok := <-e.auditCh:
			if !ok {
				flush()
				stopTimer()
				close(e.auditDone)
				return
			}
			batch = append(batch, entry)
			if len(batch) >= auditBatchSize {
				flush()
				stopTimer()
				continue
			}
			if timer == nil {
				timer = time.NewTimer(auditBatchDelay)
				timerC = timer.C
			}
		case <-timerC:
			timer = nil
			timerC = nil
			flush()
		case done := <-e.auditFlush:
			stopTimer()
		drain:
			for {
				select {
				case entry, ok := <-e.auditCh:
					if !ok {
						flush()
						close(done)
						close(e.auditDone)
						return
					}
					batch = append(batch, entry)
					if len(batch) >= auditBatchSize {
						flush()
					}
				default:
					break drain
				}
			}
			flush()
			close(done)
		}
	}
}

// FlushAudits blocks until every audit entry queued so far has been written.
// It is intended for tests and graceful shutdown; request handlers do not call it.
func (e *Engine) FlushAudits(ctx context.Context) error {
	done := make(chan struct{})
	select {
	case e.auditFlush <- done:
	case <-e.auditDone:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-e.auditDone:
		return nil
	}
}

// Close stops the engine's background workers after flushing pending audit
// entries. It is safe to call more than once; no requests may run after Close.
func (e *Engine) Close() {
	e.closeOnce.Do(func() {
		e.auditMu.Lock()
		e.auditClosed = true
		close(e.auditCh)
		e.auditMu.Unlock()
		<-e.auditDone
	})
}

func (e *Engine) event(ctx context.Context, scope, bucketKey, siteID, detail string) {
	_ = e.store.InsertRateLimitEvent(ctx, &domain.RateLimitEvent{
		TS: e.now(), Scope: scope, BucketKey: bucketKey, SiteID: siteID, Detail: detail,
	})
}

// eventThrottled records at most 10 events per minute for the same reason and
// IP bucket. Abuse counters keep learning without letting a hostile client
// write a database row per request.
func (e *Engine) eventThrottled(ctx context.Context, reason, scope, bucketKey, siteID, detail string) {
	if ok, _ := e.limiter.Allow("evt:"+reason+":"+bucketKey, 10, e.now().UTC()); ok {
		e.event(ctx, scope, bucketKey, siteID, detail)
	}
}

func sanitizeAction(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "default", true
	}
	if !actionRe.MatchString(s) {
		return "", false
	}
	return s, true
}

func normalizeHostname(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil {
			s = u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) > 253 || !hostnameRe.MatchString(s) {
		return ""
	}
	return s
}

func normalizeOrigin(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		return scheme + "://" + net.JoinHostPort(host, port)
	}
	return scheme + "://" + host
}

func containsFold(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

// CreateChallenge is the orchestrator entry point for POST /challenges.
func (e *Engine) CreateChallenge(ctx context.Context, req CreateRequest) (*CreateResponse, error) {
	now := e.now().UTC()
	if strings.TrimSpace(req.SiteKey) == "" {
		return nil, errf(http.StatusBadRequest, CodeInvalidRequest, "field 'sitekey' is required")
	}
	action, ok := sanitizeAction(req.Action)
	if !ok {
		return nil, errf(http.StatusBadRequest, CodeInvalidRequest, "invalid action")
	}
	ipHash := e.HashIP(req.HTTP.IP)

	// 1. Validate site configuration.
	site, cfg, err := e.store.FindSiteByPublicKey(ctx, req.SiteKey)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, errf(http.StatusBadRequest, CodeInvalidSiteKey, "unknown sitekey")
		}
		e.log.Error("site lookup failed", "error", err)
		return nil, internalErr(err)
	}

	// Origin / hostname allowlists.
	origin := normalizeOrigin(req.HTTP.Origin)
	hostname := normalizeHostname(req.Hostname)
	if hostname == "" && origin != "" {
		if u, err := url.Parse(origin); err == nil {
			hostname = normalizeHostname(u.Hostname())
		}
	}
	if hostname == "" {
		hostname = normalizeHostname(req.HTTP.Host)
	}
	// Browser requests (which always carry an Origin header on POST) are held
	// to the origin allowlist. Non-browser callers without an Origin header
	// are unaffected by it; hostnames (when configured) still apply.
	originAllowed := true
	if req.HTTP.Origin != "" && len(cfg.Origins) > 0 {
		originAllowed = false
		if origin != "" {
			for _, o := range cfg.Origins {
				if normalizeOrigin(o) == origin {
					originAllowed = true
					break
				}
			}
		}
	}
	hostAllowed := len(cfg.Hostnames) == 0 || (hostname != "" && containsFold(cfg.Hostnames, hostname))
	if !originAllowed || !hostAllowed {
		e.event(ctx, domain.ScopeOriginDenied, ipHash, site.ID, "origin="+origin+" host="+hostname)
		e.audit(ctx, site.ID, "client", "origin.denied", "warn", "request origin not allowed", map[string]any{
			"origin": origin, "hostname": hostname,
		})
		return nil, errf(http.StatusForbidden, CodeOriginNotAllowed, "origin is not allowed for this site")
	}

	// 2. Apply request limits.
	if ok, retry := e.limiter.Allow("challenge:ip:"+site.ID+":"+ipHash, e.cfg.Limits.ChallengePerMinuteIP, now); !ok {
		return nil, e.rateLimited(ctx, site.ID, domain.ScopeChallenge, ipHash, retry)
	}
	requestsLastMinute := e.counter.Sum("req:"+ipHash, time.Minute, now)
	sessionChallengeIP := e.counter.Sum("chal:"+ipHash, 10*time.Minute, now)

	// 2b. Agent-hardened gate: traffic state and pre-challenge ticket PoW.
	var fpHash string
	newClientTier := false
	trustedClientTier := false
	clientHash := ""
	clientState := ""
	if e.Hardened() {
		fpHash = e.FingerprintHash(req.Fingerprint)
		e.traffic.setThresholds(site.ID, cfg.Traffic.GuardedAbusePerMin, cfg.Traffic.AttackAbusePerMin)
		trafficMode, _ := e.TrafficMode(ctx, site.ID)
		if trafficMode == "block_new" {
			return nil, &Error{Code: CodeTrafficBlocked, Message: "new verifications are temporarily unavailable", Status: http.StatusTooManyRequests, RetryAfter: 60}
		}
		clientID := strings.TrimSpace(req.ClientID)
		validClient := e.ValidClientID(clientID)
		if validClient {
			clientHash = token.Hash(clientID)
			st, serr := e.store.ClientState(ctx, site.ID, clientHash)
			if serr != nil {
				e.log.Error("client state lookup failed", "error", serr)
				return nil, internalErr(serr)
			}
			clientState = st
		}
		trustedClient := validClient && clientState == "verified"
		trustedClientTier = trustedClient
		if validClient && clientState == "new" {
			newClientTier = true
		}
		suspicious := fingerprintSuspicious(req.Fingerprint)
		ag := e.evaluateAgentPolicy(cfg, req.HTTP.UserAgent, req.HTTP.IP)
		agentChallenge := ag.Matched && (ag.Action == "challenge" || ((ag.Action == "allow" || ag.Action == "limited") && !ag.Verified))
		verifiedPolicy := ag.Matched && (ag.Action == "allow" || ag.Action == "limited") && ag.Verified
		skipTicket := ag.Matched && (ag.Action == "block" || (verifiedPolicy && trafficMode != "under_attack"))
		browserExempt := skipTicket || verifiedPolicy || agentChallenge
		if !browserExempt {
			// Friction/schema check (not a proof of humanity): browser callers
			// must supply a report and fingerprint. Scripts can forge this
			// JSON; the ticket/strong challenge and budgets do the real work.
			hasBrowserEvidence := req.Browser.Present && req.Browser.JS &&
				len(req.Fingerprint) >= 3 && req.Fingerprint["v"] != nil
			if !hasBrowserEvidence {
				e.audit(ctx, site.ID, "client", "browser.required", "warn", "browser evidence required for verification", map[string]any{
					"ua_present": req.HTTP.UserAgent != "", "browser_present": req.Browser.Present,
				})
				return nil, errf(http.StatusForbidden, CodeBrowserRequired, "browser verification is required")
			}
		}
		if !skipTicket {
			needTicket := (!trustedClient && clientState != "new") || trafficMode == "under_attack" || suspicious || (ag.Matched && !skipTicket)
			if needTicket {
				ticketOK := false
				if validClient && req.Ticket != "" && req.TicketNonce != "" {
					tid, texp, _, _, verr := e.verifyTicketDetailed(req.Ticket, req.TicketNonce, site.ID, clientID, now)
					if verr == nil {
						used, uerr := e.store.UseTicket(ctx, tid, texp, now)
						if uerr != nil {
							e.log.Error("ticket consume failed", "error", uerr)
							return nil, internalErr(uerr)
						}
						ticketOK = used
						if used {
							// First-visit tier is based on current state, never on a
							// ticket claim, so extra ticket rounds cannot bypass it.
							if !trustedClient {
								newClientTier = true
							}
							if serr := e.store.SetClientState(ctx, site.ID, clientHash, "new", now); serr != nil {
								e.log.Error("client state update failed", "error", serr)
								return nil, internalErr(serr)
							}
						}
					}
				}
				if !ticketOK {
					if !validClient {
						if berr := e.chargeNewClient(ctx, site.ID, req.HTTP.IP, cfg.Traffic.AutoEscalate, now); berr != nil {
							return nil, berr
						}
						clientID = e.newClientID()
						clientHash = token.Hash(clientID)
					}
					diff := cfg.Traffic.TicketDifficulty
					if diff < pq.PoWMinDifficulty {
						diff = pq.PoWMinDifficulty
					}
					if ag.Matched && ag.Action == "challenge" {
						diff += 2
					}
					if trafficMode == "guarded" {
						diff += 1
					} else if trafficMode == "under_attack" {
						diff += 2
					}
					if suspicious {
						diff += 1
					}
					if diff > pq.PoWMaxDifficulty {
						diff = pq.PoWMaxDifficulty
					}
					return nil, &TicketRequired{Ticket: e.issueTicket(site.ID, clientID, now, diff, !validClient), ClientID: clientID}
				}
			}
		}
	}

	// Resolve the session before evaluating risk so the session limit applies.
	uaHash := token.Hash(req.HTTP.UserAgent)
	var (
		session     *domain.Session
		newSession  *domain.Session // set when session was created in memory and is not persisted yet
		newToken    string
		sessionFact domain.SessionFacts
	)
	if req.SessionToken != "" {
		sessionFact.TokenSupplied = true
		if s, err := e.store.GetSessionByTokenHash(ctx, token.Hash(req.SessionToken)); err == nil {
			if s.SiteID == site.ID && s.ExpiresAt.After(now) {
				session = s
				newToken = req.SessionToken
			}
		} else if !errors.Is(err, storage.ErrNotFound) {
			e.log.Error("session lookup failed", "error", err)
			return nil, internalErr(err)
		}
	}
	if session != nil {
		sessionFact.TokenValid = true
		if ok, retry := e.limiter.Allow("challenge:ses:"+session.ID, e.cfg.Limits.ChallengePerMinuteSession, now); !ok {
			return nil, e.rateLimited(ctx, site.ID, domain.ScopeChallenge, ipHash, retry)
		}
	} else {
		if sessionFact.TokenSupplied {
			sessionFact.TokenInvalid = true
		}
		plain, hash, terr := token.NewSessionToken()
		if terr != nil {
			return nil, internalErr(terr)
		}
		// The new session is persisted together with the challenge in one
		// transaction once the risk policy has chosen an action.
		s := &domain.Session{
			ID: token.NewID("ses", token.IDBytes), SiteID: site.ID, TokenHash: hash,
			UAHash: uaHash, IPHash: ipHash, CreatedAt: now, LastSeenAt: now,
			ExpiresAt: now.Add(e.sessionTTL),
		}
		session = s
		newSession = s
		newToken = plain
		sessionFact.New = true
	}
	sessionFact.ID = session.ID
	sessionFact.AgeSeconds = int(now.Sub(session.CreatedAt).Seconds())
	sessionFact.VerifiedCount = session.VerifiedCount
	sessionFact.PriorChallenges = session.ChallengeCount

	cookieStatus := "none"
	if req.HTTP.CookieSession != "" {
		cookieHash := token.Hash(req.HTTP.CookieSession)
		if sessionFact.TokenValid && subtle.ConstantTimeCompare([]byte(cookieHash), []byte(session.TokenHash)) == 1 {
			cookieStatus = "match"
		} else {
			cookieStatus = "mismatch"
		}
	}
	sessionFact.CookieStatus = cookieStatus
	if sessionFact.TokenValid && session.UAHash != "" && session.UAHash != uaHash {
		sessionFact.UAChanged = true
	}

	// 3. Collect available signals.
	since10 := now.Add(-10 * time.Minute)
	var stats domain.SessionStats
	if newSession == nil {
		stats, err = e.store.SessionStatsSince(ctx, session.ID, since10)
		if err != nil {
			e.log.Error("session stats failed", "error", err)
			return nil, internalErr(err)
		}
	}
	reuse, _ := e.store.CountEventsSince(ctx, domain.ScopeTokenReuse, ipHash, "", since10)
	mismatch, _ := e.store.CountEventsSince(ctx, domain.ScopeSessionBad, ipHash, "", since10)
	endpointAbuse, _ := e.store.CountEventsSince(ctx, domain.ScopeEndpointAbuse, ipHash, "", since10)
	fastCompletions, _ := e.store.CountEventsSince(ctx, domain.ScopeFastComplete, session.ID, "", since10)

	var netFacts domain.NetworkFacts
	if e.network != nil {
		netFacts = e.network.Lookup(req.HTTP.IP)
	}
	hostingProvider, hosting := netrep.Hosting(req.HTTP.IP)
	if hosting {
		netFacts.Hosting = true
		if netFacts.HostingFeed == "" {
			netFacts.HostingFeed = hostingProvider
		}
	}
	if pk, ok := netrep.Proxy(req.HTTP.IP); ok {
		netFacts.Proxy = true
		if pk == "tor" || pk == "vpn" {
			netFacts.VPN = true
		}
	}
	riskIn := &domain.RiskInput{
		Now:     now,
		SiteID:  site.ID,
		Action:  action,
		Config:  *cfg,
		Browser: req.Browser,
		Request: domain.RequestMeta{
			UserAgent: req.HTTP.UserAgent, Method: http.MethodPost, Path: "/api/v1/challenges",
			Origin: req.HTTP.Origin, Host: req.HTTP.Host, Scheme: req.HTTP.Scheme,
			Header: req.HTTP.Header, IP: req.HTTP.IP, IPHash: ipHash,
			SessionCookie: req.HTTP.CookieSession,
		},
		Session: sessionFact,
		Behavior: domain.BehaviorFacts{
			SessionChallenges10m: stats.ChallengeCount10m,
			IPChallenges10m:      sessionChallengeIP,
			IPRequests1m:         requestsLastMinute,
			SessionFailures10m:   stats.FailedCount10m,
			FastCompletions10m:   fastCompletions,
			TokenReuse10m:        reuse,
			SessionMismatch10m:   mismatch,
			EndpointAbuse10m:     endpointAbuse,
		},
		Network: netFacts,
	}

	// 4. Evaluate risk with a deterministic, explainable policy.
	policy := policies.FromSiteConfig(cfg.Risk)
	report := riskengine.New(policy).Evaluate(riskIn)
	if e.Hardened() && hosting {
		const points = 50
		report.Signals = append(report.Signals, domain.Signal{
			Name: "network.hosting", Category: "network", Value: hostingProvider, Confidence: 0.95,
			Available: true, Explanation: "client IP is in a datacenter/hosting range", Disposition: "unknown", Points: points,
		})
		raiseRiskBand(&report, cfg, points)
		if fingerprintSuspicious(req.Fingerprint) {
			report.Band = domain.BandBlock
			report.Action = domain.ActionBlock
			report.Score = 100
		} else if bandRank(domain.BandStrong) > bandRank(report.Band) {
			report.Band = domain.BandStrong
			report.Action = domain.ActionStrongChallenge
			if minStrong := cfg.Risk.Thresholds.Strong - 1; report.Score < minStrong && minStrong > 0 {
				report.Score = minStrong
			}
		}
	}
	if e.Hardened() {
		if points, why := behaviorRisk(req.Fingerprint); points > 0 {
			report.Signals = append(report.Signals, domain.Signal{
				Name: "browser.behavior", Category: domain.CategoryBrowser, Value: req.Fingerprint["trusted"],
				Confidence: 0.7, Available: true, Explanation: why, Disposition: domain.DispositionSuspicious, Points: points,
			})
			raiseRiskBand(&report, cfg, points)
		}
	}

	// 5. Select an action from the risk band.
	e.counter.Inc("req:"+ipHash, now)

	bandAction := report.Band
	usePassive := bandAction == domain.BandPassive && cfg.Challenge.PassiveApproval
	if bandAction == domain.BandPassive && !cfg.Challenge.PassiveApproval {
		bandAction = domain.BandMonitor
	}
	// Per-site manual override: always present a challenge even when the risk
	// band would allow passive approval or the silent monitor flow. The score,
	// band and decision log are unchanged; a block-band request is still blocked.
	policyHarder := 0
	forced := strings.TrimSpace(cfg.Challenge.ForceChallenge)
	if forced != "" {
		usePassive = false
		if bandAction == domain.BandPassive || bandAction == domain.BandMonitor {
			if forced == "auto" {
				bandAction = domain.BandChallenge
			}
		}
	}

	if report.Band == domain.BandBlock {
		decision := e.decisionData(session.ID, "", report)
		e.audit(ctx, site.ID, "system", "risk.decision", "info", "risk evaluated", decision)
		e.audit(ctx, site.ID, "system", "risk.blocked", "warn", "request blocked by risk policy", map[string]any{
			"session_id": session.ID, "score": report.Score, "band": report.Band, "summary": report.Summary,
		})
		if newSession == nil {
			_ = e.store.TouchSession(ctx, session.ID, now)
		}
		return nil, &Error{Code: CodeRiskBlocked, Message: "request blocked by risk policy", Status: http.StatusTooManyRequests, RetryAfter: 60}
	}

	// 5a. Ordered site policy rules (v3). Risk block-band still wins; rules
	// can allow, challenge, block, flag, step cost up or issue limited tokens.
	if pd, perr := e.evaluateSitePolicy(ctx, site.ID, cfg, req, hostname, action, report, clientState, now); perr != nil {
		return nil, internalErr(perr)
	} else if pd != nil {
		if pd.Matched || pd.Action != "allow" {
			e.audit(ctx, site.ID, "system", "policy.decision", policyAuditLevel(pd.Action), "site policy evaluated", map[string]any{
				"site_id": site.ID, "challenge_action": action, "decision": pd.Action, "matched": pd.Matched,
				"rule_id": pd.RuleID, "harder": pd.Harder, "provider": pd.ChallengeProvider, "score": pd.Score,
				"trace": pd.Trace,
			})
		}
		switch pd.Action {
		case "block", "maze":
			if newSession == nil {
				_ = e.store.TouchSession(ctx, session.ID, now)
			}
			return nil, &Error{Code: CodePolicyBlocked, Message: "request blocked by policy", Status: http.StatusForbidden}
		case "allow", "limited":
			ap := EffectiveActionPolicy(cfg, action)
			minAss := assuranceFromPolicy(ap.MinAssurance)
			// A policy allow/limited rule never overrides a risk challenge/strong
			// band or the hardened first-visit strong-challenge tier. It may only
			// short-circuit to a policy token when risk is passive/monitor, the
			// assurance floor permits it, the fingerprint is not suspicious, and
			// (in hardened mode) the client identity is already verified/trusted.
			riskOK := bandAction == domain.BandPassive || bandAction == domain.BandMonitor
			trustOK := !e.Hardened() || clientState == "verified" || clientState == "trusted"
			if riskOK && trustOK && minAss <= 1 && !fingerprintSuspicious(req.Fingerprint) {
				if berr := e.enforceMintBudgets(ctx, site.ID, action, req.HTTP.IP, cfg.Traffic.AutoEscalate, ap, now); berr != nil {
					return nil, berr
				}
				agP := agentDecision{Matched: true, Class: "policy", Crawler: pd.RuleID, Verified: true, Action: pd.Action}
				agP.Limits = domain.AgentLimits{PerMinute: pd.Limits.PerMinute, PerDay: pd.Limits.PerDay}
				return e.issuePolicyToken(ctx, site, cfg, agP, action, hostname, session, newSession, newToken, report, now, fpHash, clientHash, req.HTTP.IP)
			}
			usePassive = false
			if minAss > 1 && bandRank(domain.BandChallenge) > bandRank(bandAction) {
				bandAction = domain.BandChallenge
			}
		case "challenge":
			usePassive = false
			if bandRank(domain.BandChallenge) > bandRank(bandAction) {
				bandAction = domain.BandChallenge
			}
			if pd.ChallengeProvider != "" && pd.ChallengeProvider != "auto" {
				forced = pd.ChallengeProvider
			}
			policyHarder += pd.Harder
		case "harder":
			usePassive = false
			if bandAction == domain.BandPassive {
				bandAction = domain.BandMonitor
			}
			if pd.ChallengeProvider != "" && pd.ChallengeProvider != "auto" {
				forced = pd.ChallengeProvider
			}
			if pd.Harder > 0 {
				policyHarder += pd.Harder
			} else {
				policyHarder++
			}
		case "flag":
			// Observe-only: risk and challenge behavior are unchanged.
		}
	}

	// 5b. Agent-hardened policy: agent verdict, assurance floor and mint budgets.
	if e.Hardened() {
		ag := e.evaluateAgentPolicy(cfg, req.HTTP.UserAgent, req.HTTP.IP)
		if ag.Matched && ag.Action == "block" {
			e.audit(ctx, site.ID, "system", "agent.blocked", "warn", "agent blocked by policy", map[string]any{
				"class": ag.Class, "crawler": ag.Crawler, "verified": ag.Verified,
			})
			if newSession == nil {
				_ = e.store.TouchSession(ctx, session.ID, now)
			}
			return nil, &Error{Code: CodeAgentBlocked, Message: "automated access blocked", Status: http.StatusForbidden}
		}
		ap := EffectiveActionPolicy(cfg, action)
		minAss := assuranceFromPolicy(ap.MinAssurance)
		policyToken := ag.Matched && (ag.Action == "allow" || ag.Action == "limited") && ag.Verified && minAss <= 1 && !fingerprintSuspicious(req.Fingerprint)
		if policyToken {
			if berr := e.enforceMintBudgets(ctx, site.ID, action, req.HTTP.IP, cfg.Traffic.AutoEscalate, ap, now); berr != nil {
				return nil, berr
			}
			return e.issuePolicyToken(ctx, site, cfg, ag, action, hostname, session, newSession, newToken, report, now, fpHash, clientHash, req.HTTP.IP)
		}
		if ag.Matched && (ag.Action == "challenge" || ((ag.Action == "allow" || ag.Action == "limited") && !policyToken)) {
			e.audit(ctx, site.ID, "system", "agent.policy_decision", "info", "agent challenge required", map[string]any{
				"class": ag.Class, "crawler": ag.Crawler, "verified": ag.Verified, "action": "challenge",
			})
			usePassive = false
			if bandAction == domain.BandPassive || bandAction == domain.BandMonitor {
				bandAction = domain.BandMonitor
			}
			switch ag.Class {
			case "http_library", "browser_automation", "scanner":
				// Scripted/automation traffic gets the strong visual challenge,
				// not a cheap proof-of-work.
				bandAction = domain.BandStrong
				forced = e.preferredStrongProvider(cfg)
			default:
				if minAss >= 2 || !policyToken && (ag.Action == "allow" || ag.Action == "limited") {
					// An unverified allow/limited rule or an assurance floor above
					// the policy-token level falls back to a strong challenge.
					bandAction = domain.BandStrong
					forced = ""
				} else if ag.ChallengeProvider == "" || ag.ChallengeProvider == "pow" {
					forced = domain.ProviderPoW
				} else {
					forced = ""
				}
			}
		}
		switch {
		case minAss >= 3:
			bandAction = domain.BandStrong
			usePassive = false
			if forced == domain.ProviderPoW || forced == "auto" {
				forced = ""
			}
		case minAss == 2:
			usePassive = false
			if bandAction == domain.BandPassive || bandAction == domain.BandMonitor || bandAction == domain.BandChallenge {
				bandAction = domain.BandStrong
			}
			if forced == domain.ProviderPoW || forced == "auto" {
				forced = ""
			}
		case minAss == 1 && bandAction == domain.BandPassive:
			bandAction = domain.BandMonitor
			usePassive = false
		}
		if trustedClientTier && !newClientTier {
			// Verified humans get low-friction PoW tokens, but only within a
			// small per-client quota; beyond it they must clear another strong
			// visual challenge (so agents cannot amortize one vision solve).
			okMin, merr := e.checkBudget(ctx, "client:trust:"+site.ID+":"+clientHash+":min", time.Minute, 3, now)
			if merr != nil {
				return nil, internalErr(merr)
			}
			okHour, herr := e.checkBudget(ctx, "client:trust:"+site.ID+":"+clientHash+":hour", time.Hour, 10, now)
			if herr != nil {
				return nil, internalErr(herr)
			}
			if !okMin || !okHour {
				newClientTier = true
			}
		}
		if newClientTier {
			// A brand-new identity (or a verified client past its cheap-token
			// quota) must clear a strong interactive challenge after its ticket;
			// returning clients otherwise keep the site's action policy.
			bandAction = domain.BandStrong
			usePassive = false
			if forced == "" || forced == "auto" || forced == domain.ProviderPoW {
				forced = e.preferredStrongProvider(cfg)
			}
		}
		if report.Band == domain.BandPassive && bandAction == domain.BandPassive && !cfg.Challenge.PassiveApproval {
			usePassive = false
		}
		if berr := e.enforceMintBudgets(ctx, site.ID, action, req.HTTP.IP, cfg.Traffic.AutoEscalate, ap, now); berr != nil {
			return nil, berr
		}
	}

	if usePassive {
		plainTok, tokHash, terr := token.NewVerificationToken()
		if terr != nil {
			return nil, internalErr(terr)
		}
		chID := token.NewID(token.PrefixChall, 16)
		ch := &domain.Challenge{
			ID: chID, SiteID: site.ID, SessionID: session.ID, Provider: domain.ProviderPassive,
			State: domain.StateCreated, Action: action, Hostname: hostname,
			Payload: json.RawMessage(`{}`), PublicPayload: json.RawMessage(`{}`),
			MaxAttempts: 1, RiskScore: report.Score, RiskBand: report.Band,
			ClientHash: clientHash, Assurance: 0,
			CreatedAt: now, ExpiresAt: now.Add(e.challengeTTL), UpdatedAt: now,
		}
		bindMode, bindHash := e.bindRemoteIPFor(cfg, action, req.HTTP.IP)
		tok := &domain.VerificationToken{
			ID: token.NewID(token.PrefixTokenID, 12), TokenHash: tokHash, SiteID: site.ID,
			ChallengeID: chID, SessionID: session.ID, Action: action, Hostname: hostname,
			CreatedAt: now, ExpiresAt: now.Add(e.tokenTTLFor(cfg, action)),
			Assurance: 0, BindRemoteIP: bindMode, RemoteIPHash: bindHash,
		}
		decision := e.decisionData(session.ID, chID, report)
		if fpHash != "" {
			decision["fingerprint_hash"] = fpHash
		}
		audits := []*domain.AuditLog{
			e.buildAudit(site.ID, "system", "risk.decision", "info", "risk evaluated", decision),
			e.buildAudit(site.ID, "system", "challenge.verified", "info", "passive verification issued a token", map[string]any{
				"challenge_id": chID, "provider": domain.ProviderPassive, "risk_score": report.Score, "risk_band": report.Band,
			}),
		}
		// One transaction: new session (if any), challenge lifecycle, token, audits.
		if err := e.store.CreatePassiveVerification(ctx, newSession, ch, tok, audits, now); err != nil {
			e.log.Error("passive verification failed", "error", err)
			return nil, internalErr(err)
		}
		e.counter.Inc("chal:"+ipHash, now)
		tok.Provider = domain.ProviderPassive
		return &CreateResponse{
			Status: "verified", SessionToken: newToken, Token: plainTok,
			ExpiresAt: tok.ExpiresAt, Report: report,
		}, nil
	}

	// 6. Create challenge state through the selected provider.
	var (
		provider providers.Provider
		strength string
		perr     error
	)
	// The audio accessibility alternative may switch any interactive/strong
	// challenge to audio when enabled, including forced strong/cognitive paths.
	// (selectProvider already honours preferred_type="audio" in the adaptive
	// path; this also covers explicit force_challenge and first-visit forcing.)
	if req.PreferredType == domain.ProviderAudio && cfg.Challenge.AudioAlternative {
		if ap, ok := e.registry.Get(domain.ProviderAudio); ok {
			provider = ap
			strength = providers.StrengthInteractive
			if bandAction == domain.BandStrong {
				strength = providers.StrengthStrong
			}
		}
	}
	if provider == nil {
		if forced != "" && forced != "auto" {
			if fp, fs, ok := e.selectForcedProvider(cfg, forced, bandAction); ok {
				provider, strength = fp, fs
			} else {
				provider, strength, perr = e.selectProvider(cfg, bandAction, req.PreferredType)
			}
		} else {
			provider, strength, perr = e.selectProvider(cfg, bandAction, req.PreferredType)
		}
	}
	if perr != nil {
		e.log.Error("provider selection failed", "error", perr)
		return nil, internalErr(perr)
	}
	chID := token.NewID(token.PrefixChall, 16)
	expiresAt := now.Add(e.challengeTTL)
	assetBase := strings.TrimSuffix(e.baseURL, "/") + "/api/v1/assets"
	if e.baseURL == "" {
		assetBase = "/api/v1/assets"
	}
	chCfg := cfg.Challenge
	if provider.Type() == domain.ProviderPoW {
		// Adaptive Argon2id cost: higher risk / mobile-less-desktop / guarded
		// traffic steps memory cost by one exponent per tier.
		diff := chCfg.PoW.Difficulty
		if report.Score >= cfg.Risk.Thresholds.Monitor {
			diff++
		}
		diff += policyHarder
		if newClientTier {
			diff++
		}
		if platform, _ := req.Fingerprint["platform"].(string); platform == "" {
			diff++ // missing platform report: slightly more expensive
		}
		if traffic, _ := e.TrafficMode(ctx, site.ID); traffic == "guarded" || traffic == "under_attack" {
			diff++
		}
		if diff < pq.PoWMinDifficulty {
			diff = pq.PoWMinDifficulty
		}
		if diff > pq.PoWMaxDifficulty {
			diff = pq.PoWMaxDifficulty
		}
		chCfg.PoW.Difficulty = diff
	}
	if newClientTier && chCfg.Image.Mode == "mixed" {
		// First-visit identity proof uses the harder unlabeled odd-one-out mode
		// rather than a labelled category selection grid.
		chCfg.Image.Mode = "odd_one_out"
	}
	if provider.Type() == domain.ProviderCognitive {
		// Adaptive chain: risky/suspicious sessions and verified clients past
		// their cheap-token quota must clear two independent puzzles. Normal
		// first visits and returning humans stay on one.
		if report.Band == domain.BandStrong || report.Band == domain.BandBlock || fingerprintSuspicious(req.Fingerprint) ||
			policyHarder > 0 || (newClientTier && trustedClientTier) {
			if chCfg.Cognitive.Chain < 2 {
				chCfg.Cognitive.Chain = 2
			}
		}
	}
	createIn := providers.CreateInput{
		ChallengeID: chID, SiteID: site.ID, SessionID: session.ID, Action: action,
		Strength: strength, ExpiresAt: expiresAt, Now: now, Config: chCfg,
		Assets: e, AssetBaseURL: assetBase,
		AssetURL: func(id string) string {
			if alias := e.SignAssetAlias(id); alias != "" {
				return assetBase + "/" + alias + "/image"
			}
			return assetBase + "/" + id + "/image"
		},
	}
	created, cerr := provider.Create(ctx, createIn)
	if cerr != nil && provider.Type() == domain.ProviderImage {
		// Sites whose image configuration is temporarily unusable (for example
		// a filtered pack with too few tiles) fall back to the text challenge
		// instead of failing the request.
		if p2, ok := e.registry.Get(domain.ProviderText); ok {
			provider = p2
			created, cerr = p2.Create(ctx, createIn)
		}
	}
	if cerr != nil {
		e.log.Error("provider create failed", "provider", provider.Type(), "error", cerr)
		return nil, internalErr(cerr)
	}
	secretJSON, err := json.Marshal(created.Secret)
	if err != nil {
		return nil, internalErr(err)
	}
	publicJSON, err := json.Marshal(created.Public)
	if err != nil {
		return nil, internalErr(err)
	}
	if created.MaxAttempts < 1 {
		created.MaxAttempts = 1
	}
	if created.MaxAttempts > maxAttSignedInt {
		created.MaxAttempts = maxAttSignedInt
	}
	chAssurance := 2
	if provider.Type() == domain.ProviderPoW || provider.Type() == "agent_policy" {
		chAssurance = 1
	} else if strength == providers.StrengthStrong {
		chAssurance = 3
	}
	ch := &domain.Challenge{
		ID: chID, SiteID: site.ID, SessionID: session.ID, Provider: provider.Type(),
		State: domain.StateCreated, Action: action, Hostname: hostname,
		Payload: secretJSON, PublicPayload: publicJSON,
		MaxAttempts: created.MaxAttempts, Difficulty: created.Difficulty,
		RiskScore: report.Score, RiskBand: report.Band,
		ClientHash: clientHash, Assurance: chAssurance,
		CreatedAt: now, ExpiresAt: expiresAt, UpdatedAt: now,
	}
	audits := []*domain.AuditLog{
		e.buildAudit(site.ID, "system", "risk.decision", "info", "risk evaluated", e.decisionData(session.ID, chID, report)),
		e.buildAudit(site.ID, "system", "challenge.issued", "info", "challenge issued", func() map[string]any {
			data := map[string]any{
				"challenge_id": chID, "provider": provider.Type(), "strength": strength,
				"risk_score": report.Score, "risk_band": report.Band, "signals": topSignals(report, 4),
			}
			if forced != "" {
				data["force_challenge"] = forced
			}
			return data
		}()),
	}
	// One transaction: new session (if any), CREATED → ISSUED challenge, audits.
	if err := e.store.CreateIssuedChallenge(ctx, newSession, ch, audits, now); err != nil {
		e.log.Error("challenge issue failed", "error", err)
		return nil, internalErr(err)
	}
	e.counter.Inc("chal:"+ipHash, now)
	return &CreateResponse{
		Status: "challenge", SessionToken: newToken,
		Challenge: &domain.PublicChallenge{
			ID: chID, Type: provider.Type(), ExpiresAt: expiresAt.Unix(),
			ExpiresIn: int(e.challengeTTL.Seconds()), MaxAttempts: created.MaxAttempts,
			AttemptsLeft: created.MaxAttempts, Payload: publicJSON,
		},
		Report: report,
	}, nil
}

func (e *Engine) rateLimited(ctx context.Context, siteID, scope, ipHash string, retry time.Duration) *Error {
	secs := int(retry.Seconds() + 0.999)
	if secs < 1 {
		secs = 1
	}
	// Throttle the event/audit writes so a flood of rejected requests cannot
	// grow the database at request rate: at most 6 rows per minute per scope+IP.
	if ok, _ := e.limiter.Allow("rlevent:"+scope+":"+ipHash, 6, e.now().UTC()); ok {
		e.event(ctx, scope, ipHash, siteID, "threshold_exceeded")
		e.audit(ctx, siteID, "system", "rate.limited", "warn", "request rate limit exceeded", map[string]any{
			"scope": scope, "retry_after": secs,
		})
	}
	return &Error{Code: CodeRateLimited, Message: "too many requests", Status: http.StatusTooManyRequests, RetryAfter: secs}
}

// preferredStrongProvider returns the site's first configured strong provider
// that is registered, falling back to image when available. It keeps forced
// strong paths (new clients, scripted agents) aligned with strong_order, so a
// site that prefers cognitive puzzles is not sent to static images.
func (e *Engine) preferredStrongProvider(cfg *domain.SiteConfig) string {
	for _, t := range cfg.Challenge.StrongOrder {
		if t == domain.ProviderImage || t == domain.ProviderCognitive || t == domain.ProviderText {
			if _, ok := e.registry.Get(t); ok {
				return t
			}
		}
	}
	for _, t := range []string{domain.ProviderCognitive, domain.ProviderImage} {
		if _, ok := e.registry.Get(t); ok {
			return t
		}
	}
	return ""
}

// selectForcedProvider returns the manually configured challenge provider for
// a site, regardless of the interactive/strong order lists. High-risk requests
// keep the stronger parameters of the strong band.
func (e *Engine) selectForcedProvider(cfg *domain.SiteConfig, forced, band string) (providers.Provider, string, bool) {
	switch forced {
	case domain.ProviderPoW, domain.ProviderArithmetic, domain.ProviderImage, domain.ProviderText, domain.ProviderAudio, domain.ProviderCognitive:
	default:
		return nil, "", false
	}
	if forced == domain.ProviderAudio && !cfg.Challenge.AudioAlternative {
		return nil, "", false
	}
	p, ok := e.registry.Get(forced)
	if !ok {
		return nil, "", false
	}
	strength := providers.StrengthInteractive
	if band == domain.BandStrong {
		strength = providers.StrengthStrong
	}
	return p, strength, true
}

func (e *Engine) selectProvider(cfg *domain.SiteConfig, band, preferred string) (providers.Provider, string, error) {
	strength := providers.StrengthInteractive
	var order []string
	switch band {
	case domain.BandMonitor:
		order = []string{domain.ProviderPoW}
	case domain.BandStrong:
		order = cfg.Challenge.StrongOrder
		strength = providers.StrengthStrong
		if len(order) == 0 {
			order = cfg.Challenge.InteractiveOrder
		}
	default:
		order = cfg.Challenge.InteractiveOrder
	}

	usable := func(t string) bool {
		if _, ok := e.registry.Get(t); !ok {
			return false
		}
		if t == domain.ProviderAudio && !cfg.Challenge.AudioAlternative {
			return false
		}
		return t == domain.ProviderPoW || t == domain.ProviderArithmetic || t == domain.ProviderImage || t == domain.ProviderText || t == domain.ProviderAudio || t == domain.ProviderCognitive
	}

	// Honour an explicit client preference only when the site permits that
	// provider for this band (the audio accessibility alternative is always
	// allowed when enabled). A client cannot downgrade its band's challenge.
	if preferred != "" && preferred != domain.ProviderPassive && usable(preferred) {
		if preferred == domain.ProviderAudio || containsFold(order, preferred) {
			if p, ok := e.registry.Get(preferred); ok {
				return p, strength, nil
			}
		}
	}

	candidates := make([]string, 0, len(order))
	for _, t := range order {
		if usable(t) {
			candidates = append(candidates, t)
		}
	}
	if len(candidates) == 0 {
		if band == domain.BandStrong {
			// Strong order may be empty or only contain unregistered providers.
			for _, t := range cfg.Challenge.InteractiveOrder {
				if usable(t) {
					candidates = append(candidates, t)
				}
			}
		}
		if len(candidates) == 0 {
			if p, ok := e.registry.Get(domain.ProviderPoW); ok {
				return p, providers.StrengthInteractive, nil
			}
			return nil, "", errors.New("no challenge provider is available")
		}
	}
	idx := cryptoIntN(len(candidates))
	typ := candidates[idx]
	p, ok := e.registry.Get(typ)
	if !ok {
		return nil, "", fmt.Errorf("provider %q not registered", typ)
	}
	return p, strength, nil
}

// cryptoIntN returns a uniform random int in [0, n) using crypto/rand.
func cryptoIntN(n int) int {
	if n <= 1 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0
	}
	return int(v.Int64())
}

func (e *Engine) decisionData(sessionID, challengeID string, report domain.RiskReport) map[string]any {
	return map[string]any{
		"session_id": sessionID, "challenge_id": challengeID,
		"action": report.Action, "score": report.Score, "band": report.Band,
		"signals": report.Signals, "summary": report.Summary,
	}
}

func topSignals(report domain.RiskReport, n int) []map[string]any {
	type pair struct {
		name   string
		points int
		disp   string
	}
	all := make([]pair, 0, len(report.Signals))
	for _, s := range report.Signals {
		if s.Available && s.Points != 0 {
			all = append(all, pair{s.Name, s.Points, s.Disposition})
		}
	}
	// insertion sort by absolute contribution, descending (small n).
	for i := 1; i < len(all); i++ {
		for j := i; j > 0 && absInt(all[j].points) > absInt(all[j-1].points); j-- {
			all[j], all[j-1] = all[j-1], all[j]
		}
	}
	if len(all) > n {
		all = all[:n]
	}
	out := make([]map[string]any, 0, len(all))
	for _, p := range all {
		out = append(out, map[string]any{"name": p.name, "points": p.points, "disposition": p.disp})
	}
	return out
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// Pick implements providers.AssetSource.
func (e *Engine) Pick(ctx context.Context, siteID string, categories, packs []string, limit int) ([]providers.AssetInfo, error) {
	assets, err := e.store.PickAssets(ctx, siteID, categories, packs, limit)
	if err != nil {
		return nil, err
	}
	out := make([]providers.AssetInfo, 0, len(assets))
	for _, a := range assets {
		out = append(out, providers.AssetInfo{
			ID: a.ID, Category: a.Category, Label: a.Label,
			URL: e.assetURL(a.ID), Digest: a.Digest,
		})
	}
	return out, nil
}

// Categories implements providers.AssetSource.
func (e *Engine) Categories(ctx context.Context, siteID string, packs []string) ([]string, error) {
	return e.store.AssetCategories(ctx, siteID, packs)
}

func (e *Engine) assetURL(id string) string {
	base := strings.TrimSuffix(e.baseURL, "/")
	return base + "/api/v1/assets/" + id + "/image"
}

// VerifyChallenge is the orchestrator entry point for challenge verification.
func (e *Engine) VerifyChallenge(ctx context.Context, req VerifyRequest) (*VerifyResponse, error) {
	now := e.now().UTC()
	ipHash := e.HashIP(req.IP)
	// Per-IP limit comes before any lookup or synchronous abuse-event write so
	// unauthenticated verify floods cannot grow the database at request rate.
	if ok, retry := e.limiter.Allow("verify:ip:"+ipHash, e.cfg.Limits.VerifyPerMinuteIP, now); !ok {
		return nil, e.rateLimited(ctx, "", domain.ScopeVerify, ipHash, retry)
	}
	ch, err := e.store.GetChallenge(ctx, req.ChallengeID)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			e.eventThrottled(ctx, "verify_abuse", domain.ScopeEndpointAbuse, ipHash, "", "unknown challenge id")
			return nil, errf(http.StatusNotFound, CodeChallengeNotFound, "challenge not found")
		}
		e.log.Error("challenge lookup failed", "error", err)
		return nil, internalErr(err)
	}

	// The challenge must be verified by the session it was issued to.
	if req.SessionToken == "" {
		e.eventThrottled(ctx, "verify_session_bad", domain.ScopeSessionBad, ipHash, ch.SiteID, "missing session token")
		return nil, errf(http.StatusForbidden, CodeSessionMismatch, "session token does not match this challenge")
	}
	sess, err := e.store.GetSessionByTokenHash(ctx, token.Hash(req.SessionToken))
	if err != nil || sess.SiteID != ch.SiteID || sess.ID != ch.SessionID || !sess.ExpiresAt.After(now) {
		if err != nil && !errors.Is(err, storage.ErrNotFound) {
			e.log.Error("session lookup failed", "error", err)
			return nil, internalErr(err)
		}
		e.eventThrottled(ctx, "verify_session_bad", domain.ScopeSessionBad, ipHash, ch.SiteID, "session mismatch for challenge")
		e.audit(ctx, ch.SiteID, "client", "challenge.session_mismatch", "warn", "verification attempted with mismatched session", map[string]any{
			"challenge_id": ch.ID,
		})
		return nil, errf(http.StatusForbidden, CodeSessionMismatch, "session token does not match this challenge")
	}
	if ok, retry := e.limiter.Allow("verify:ses:"+sess.ID, e.cfg.Limits.VerifyPerMinuteSession, now); !ok {
		return nil, e.rateLimited(ctx, ch.SiteID, domain.ScopeVerify, ipHash, retry)
	}

	if err := e.rejectUnverifiable(ctx, ch, now); err != nil {
		return nil, err
	}

	// Atomic transition into VERIFYING; only one concurrent request can win.
	started := now
	ok, err := e.store.BeginChallengeVerify(ctx, ch.ID, started)
	if err != nil {
		e.log.Error("begin verify failed", "error", err)
		return nil, internalErr(err)
	}
	if !ok {
		// Something changed between our read and the guarded update.
		latest, lerr := e.store.GetChallenge(ctx, ch.ID)
		if lerr != nil {
			return nil, internalErr(lerr)
		}
		if eerr := e.rejectUnverifiable(ctx, latest, e.now().UTC()); eerr != nil {
			return nil, eerr
		}
		if latest.State == domain.StateVerifying {
			return nil, errf(http.StatusConflict, CodeVerificationBusy, "verification already in progress")
		}
		if latest.State == domain.StateVerified {
			return nil, errf(http.StatusConflict, CodeAlreadyVerified, "challenge was already verified")
		}
		return nil, errf(http.StatusConflict, CodeInvalidState, "challenge cannot be verified in its current state")
	}

	// Once the attempt is claimed, finishing it must not depend on the client
	// staying connected. A detached context plus the safety net below guarantee
	// the challenge never stays stuck in VERIFYING.
	workCtx, workCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer workCancel()
	finished := false
	defer func() {
		if finished {
			return
		}
		actx, acancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer acancel()
		if _, aerr := e.store.AbortChallengeVerify(actx, ch.ID, e.now().UTC()); aerr != nil {
			e.log.Error("abort verify failed", "challenge_id", ch.ID, "error", aerr)
		}
	}()

	provider, ok := e.registry.Get(ch.Provider)
	if !ok {
		// Roll forward to a failed attempt so the challenge does not stay stuck.
		_ = e.store.FailChallengeVerify(workCtx, ch.ID, e.now().UTC(), ch.Attempts+1 >= ch.MaxAttempts)
		finished = true
		e.log.Error("provider missing for challenge", "provider", ch.Provider, "challenge_id", ch.ID)
		return nil, internalErr(fmt.Errorf("provider %q not registered", ch.Provider))
	}
	answer := req.Answer
	if len(answer) == 0 {
		answer = json.RawMessage("null")
	}
	result, verr := provider.Verify(workCtx, providers.VerifyInput{Challenge: ch, Answer: answer, Now: started})
	if verr != nil {
		e.log.Error("provider verify error", "provider", ch.Provider, "challenge_id", ch.ID, "error", verr)
		result = providers.VerifyResult{Correct: false, Reason: "error"}
	}
	now = e.now().UTC()
	newAttempts := ch.Attempts + 1

	if result.Correct {
		plain, hash, terr := token.NewVerificationToken()
		if terr != nil {
			return nil, internalErr(terr)
		}
		ttl := e.tokenTTL
		bindMode, bindHash := "off", ""
		if e.Hardened() {
			if _, scfg, serr := e.store.GetSiteWithConfig(ctx, ch.SiteID); serr == nil {
				ttl = e.tokenTTLFor(scfg, ch.Action)
				bindMode, bindHash = e.bindRemoteIPFor(scfg, ch.Action, req.IP)
			}
		}
		assurance := ch.Assurance
		if assurance == 0 {
			assurance = domain.AssuranceForProvider(ch.Provider)
		}
		tok := &domain.VerificationToken{
			ID: token.NewID(token.PrefixTokenID, 12), TokenHash: hash, SiteID: ch.SiteID,
			ChallengeID: ch.ID, SessionID: ch.SessionID, Action: ch.Action, Hostname: ch.Hostname,
			CreatedAt: now, ExpiresAt: now.Add(ttl), Provider: ch.Provider,
			Assurance: assurance, BindRemoteIP: bindMode, RemoteIPHash: bindHash,
		}
		verifyMS := int(now.Sub(started).Milliseconds())
		if verifyMS < 0 {
			verifyMS = 0
		}
		if err := e.store.CompleteChallengeVerify(workCtx, ch, tok, now, verifyMS); err != nil {
			e.log.Error("complete verify failed", "challenge_id", ch.ID, "error", err)
			return nil, internalErr(err)
		}
		if e.Hardened() && ch.ClientHash != "" && req.ClientID != "" && e.ValidClientID(req.ClientID) &&
			token.Hash(strings.TrimSpace(req.ClientID)) == ch.ClientHash && assurance >= 2 {
			if serr := e.store.SetClientState(workCtx, ch.SiteID, ch.ClientHash, "verified", now); serr != nil {
				e.log.Error("client state verify update failed", "error", serr)
			}
		}
		finished = true
		completionMS := int64(-1)
		fast := false
		if ch.IssuedAt != nil && ch.Provider != domain.ProviderPoW && ch.Provider != domain.ProviderPassive {
			completionMS = now.Sub(*ch.IssuedAt).Milliseconds()
			if completionMS >= 0 && completionMS < fastCompletion.Milliseconds() {
				fast = true
				e.event(workCtx, domain.ScopeFastComplete, ch.SessionID, ch.SiteID, ch.Provider)
			}
		}
		e.audit(ctx, ch.SiteID, "system", "challenge.verified", "info", "challenge solved", map[string]any{
			"challenge_id": ch.ID, "provider": ch.Provider, "attempts": newAttempts,
			"verify_ms": verifyMS, "completion_ms": completionMS, "fast_completion": fast,
			"risk_score": ch.RiskScore, "risk_band": ch.RiskBand,
		})
		return &VerifyResponse{Status: "verified", Token: plain, ExpiresAt: tok.ExpiresAt, ChallengeType: ch.Provider}, nil
	}

	exhausted := newAttempts >= ch.MaxAttempts
	if err := e.store.FailChallengeVerify(workCtx, ch.ID, now, exhausted); err != nil {
		e.log.Error("fail verify failed", "challenge_id", ch.ID, "error", err)
		return nil, internalErr(err)
	}
	finished = true
	left := ch.MaxAttempts - newAttempts
	if left < 0 {
		left = 0
	}
	e.audit(ctx, ch.SiteID, "system", "challenge.failed", "info", "incorrect challenge answer", map[string]any{
		"challenge_id": ch.ID, "provider": ch.Provider, "reason": result.Reason,
		"attempts": newAttempts, "max_attempts": ch.MaxAttempts, "attempts_left": left, "exhausted": exhausted,
	})
	return &VerifyResponse{Status: "failed", AttemptsLeft: left, ChallengeType: ch.Provider}, nil
}

// rejectUnverifiable inspects a challenge that cannot be verified right now and
// returns the appropriate terminal error, expiring it when past its deadline.
func (e *Engine) rejectUnverifiable(ctx context.Context, ch *domain.Challenge, now time.Time) error {
	switch ch.State {
	case domain.StateVerified:
		return errf(http.StatusConflict, CodeAlreadyVerified, "challenge was already verified")
	case domain.StateExhausted:
		return errf(http.StatusGone, CodeChallengeExhausted, "challenge has no attempts left")
	case domain.StateExpired:
		return errf(http.StatusGone, CodeChallengeExpired, "challenge has expired")
	case domain.StateVerifying:
		if ch.VerifyStartedAt != nil && now.Sub(*ch.VerifyStartedAt) <= staleVerifyAfter {
			return errf(http.StatusConflict, CodeVerificationBusy, "verification already in progress")
		}
		// The previous verifier died without finishing (crash, timeout, lost
		// connection). Release the claim so the session can try again.
		aborted, aerr := e.store.AbortChallengeVerify(ctx, ch.ID, now)
		if aerr != nil {
			e.log.Error("abort stale verify failed", "challenge_id", ch.ID, "error", aerr)
			return errf(http.StatusConflict, CodeVerificationBusy, "verification already in progress")
		}
		if !aborted {
			return errf(http.StatusConflict, CodeVerificationBusy, "verification already in progress")
		}
		ch.State = domain.StateFailed
		if ch.Attempts >= ch.MaxAttempts {
			ch.State = domain.StateExhausted
		}
	}
	if !ch.ExpiresAt.After(now) {
		_, _ = e.store.ExpireChallengeIfOpen(ctx, ch.ID, now)
		return errf(http.StatusGone, CodeChallengeExpired, "challenge has expired")
	}
	if ch.State == domain.StateCreated {
		return errf(http.StatusConflict, CodeInvalidState, "challenge was not issued")
	}
	if ch.State == domain.StateFailed && ch.Attempts >= ch.MaxAttempts {
		return errf(http.StatusGone, CodeChallengeExhausted, "challenge has no attempts left")
	}
	return nil
}

// SiteVerify redeems a verification token. It returns a result for every
// ordinary failure (with reCAPTCHA-style error codes) and an *Error only for
// rate limiting.
func (e *Engine) SiteVerify(ctx context.Context, req SiteVerifyRequest) (*SiteVerifyResult, error) {
	now := e.now().UTC()
	ipHash := e.HashIP(req.RemoteIP)

	// Limit unauthenticated attempts per IP before doing any hashing/lookups.
	if ok, retry := e.limiter.Allow("siteverify:ip:"+ipHash, e.cfg.Limits.SiteVerifyPerMinute, now); !ok {
		return nil, e.rateLimited(ctx, "", domain.ScopeSiteVerify, ipHash, retry)
	}
	if req.Secret == "" {
		return failSiteVerify(SiteVerifyMissingSecret), nil
	}
	site, err := e.store.FindSiteBySecretHash(ctx, token.Hash(req.Secret))
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return failSiteVerify(SiteVerifyInvalidSecret), nil
		}
		e.log.Error("siteverify secret lookup failed", "error", err)
		return nil, internalErr(err)
	}
	if ok, retry := e.limiter.Allow("siteverify:site:"+site.ID, e.cfg.Limits.SiteVerifyPerMinute, now); !ok {
		return nil, e.rateLimited(ctx, site.ID, domain.ScopeSiteVerify, ipHash, retry)
	}
	if req.Response == "" {
		return failSiteVerify(SiteVerifyMissingResponse), nil
	}

	res, err := e.store.ConsumeToken(ctx, token.Hash(req.Response), site.ID, now, ipHash)
	if err != nil {
		// Storage failure is ours, not the caller's: surface it as a 500 so
		// outages are not mistaken for invalid tokens.
		e.log.Error("token consume failed", "error", err)
		return nil, internalErr(err)
	}
	switch res.Status {
	case storage.ConsumeOK:
		tok := res.Token
		chType := tok.Provider
		if chType == "" {
			chType = domain.ProviderPassive
		}
		// Optional server-enforced action check (SDK middlewares always send it).
		if req.ExpectedAction != "" && req.ExpectedAction != tok.Action {
			e.audit(ctx, site.ID, "system", "token.action_mismatch", "warn", "verification token action mismatch", map[string]any{
				"token_id": tok.ID, "expected": req.ExpectedAction, "actual": tok.Action,
			})
			return failSiteVerify(SiteVerifyActionMismatch), nil
		}
		// Optional per-action remote-IP binding.
		if tok.BindRemoteIP == "exact" || tok.BindRemoteIP == "subnet" {
			if strings.TrimSpace(req.RemoteIP) == "" {
				return failSiteVerify(SiteVerifyMissingRemoteIP), nil
			}
			var got string
			if tok.BindRemoteIP == "exact" {
				got = token.HMAC(e.seed.Key("remoteip-bind/v1"), "ipbind:exact:"+strings.TrimSpace(req.RemoteIP))
			} else {
				got = token.HMAC(e.seed.Key("remoteip-bind/v1"), "ipbind:subnet:"+prefixBucket(req.RemoteIP))
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(tok.RemoteIPHash)) != 1 {
				e.audit(ctx, site.ID, "system", "token.ip_mismatch", "warn", "verification token remote IP mismatch", map[string]any{
					"token_id": tok.ID,
				})
				return failSiteVerify(SiteVerifyIPMismatch), nil
			}
		}
		assurance := tok.Assurance
		if assurance == 0 && chType != domain.ProviderPassive {
			assurance = domain.AssuranceForProvider(chType)
		}
		e.audit(ctx, site.ID, "system", "token.consumed", "info", "verification token redeemed", map[string]any{
			"token_id": tok.ID, "challenge_id": tok.ChallengeID, "challenge_type": chType, "action": tok.Action,
			"assurance": assurance, "access": tok.Access,
		})
		siteKey := ""
		if keys, kerr := e.store.ListKeys(ctx, site.ID); kerr == nil {
			for _, k := range keys {
				if k.RevokedAt == nil {
					siteKey = k.PublicKey
					break
				}
			}
		}
		out := &SiteVerifyResult{
			Success: true, SiteKey: siteKey, Action: tok.Action, Hostname: tok.Hostname,
			ChallengeTS: tok.CreatedAt.UTC(), ChallengeType: chType, Assurance: assurance,
			Access: tok.Access, ErrorCodes: []string{},
		}
		if tok.AgentClass != "" {
			out.Agent = &AgentVerdict{Class: tok.AgentClass, Crawler: tok.AgentCrawler, Verified: tok.AgentVerified}
		}
		return out, nil
	case storage.ConsumeAlreadyUsed, storage.ConsumeExpired:
		if res.Status == storage.ConsumeAlreadyUsed {
			e.event(ctx, domain.ScopeTokenReuse, ipHash, site.ID, "token_id="+tokenID(res.Token))
			e.audit(ctx, site.ID, "system", "token.reuse", "warn", "verification token reuse attempt", map[string]any{
				"token_id": tokenID(res.Token),
			})
		}
		return failSiteVerify(SiteVerifyTimeoutOrUsed), nil
	default: // not found or wrong site
		e.audit(ctx, site.ID, "system", "token.invalid", "warn", "invalid verification token presented", map[string]any{
			"reason": "not_found_or_wrong_site",
		})
		return failSiteVerify(SiteVerifyInvalidResponse), nil
	}
}

func tokenID(t *domain.VerificationToken) string {
	if t == nil {
		return ""
	}
	return t.ID
}
