package engine

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/netrep"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

// TicketInfo is the public proof-of-work ticket returned when a client must
// pay a small CPU cost before a challenge is created.
type TicketInfo struct {
	Ticket     string `json:"ticket"`
	Algorithm  string `json:"algorithm"`
	Difficulty int    `json:"difficulty"`
	ExpiresAt  int64  `json:"expires_at"`
	Salt       string `json:"salt"`
	MemoryKiB  uint32 `json:"m_kib"`
	Time       uint32 `json:"time"`
	Threads    uint32 `json:"threads"`
}

// TicketRequired is returned by CreateChallenge when the caller must solve a
// pre-challenge ticket. The HTTP layer serializes it as 403 ticket_required.
type TicketRequired struct {
	Ticket   TicketInfo `json:"ticket"`
	ClientID string     `json:"client_id"`
}

func (t *TicketRequired) Error() string { return CodeTicketRequired }

// AsTicketRequired extracts a *TicketRequired from err.
func AsTicketRequired(err error) (*TicketRequired, bool) {
	var t *TicketRequired
	if errors.As(err, &t) {
		return t, true
	}
	return nil, false
}

// Hardened reports whether production-grade agent-hardened defaults are active.
func (e *Engine) Hardened() bool {
	return e.cfg != nil && e.cfg.Env == "production"
}

func (e *Engine) nowUTC() time.Time { return e.now().UTC() }

// --- client identity ---

func (e *Engine) clientSig(id string) string {
	return token.HMAC(e.seed.Key("client-id/v1"), "client:"+id)[:64]
}

func (e *Engine) newClientID() string {
	id := "vcid_" + token.NewID("c", 16)[2:]
	return id + "." + e.clientSig(id)
}

// ValidClientID reports whether id has a valid server signature.
func (e *Engine) ValidClientID(id string) bool {
	if !e.Hardened() {
		// In development any syntactically present id is accepted so local
		// integrations can be tested without the full ticket flow.
		return strings.HasPrefix(id, "vcid_") && len(id) >= 12 && len(id) <= 160
	}
	i := strings.LastIndexByte(id, '.')
	if i <= 0 || len(id) > 200 {
		return false
	}
	body, sig := id[:i], id[i+1:]
	if !strings.HasPrefix(body, "vcid_") || len(sig) != 64 {
		return false
	}
	want := e.clientSig(body)
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(sig)), []byte(want)) == 1
}

// ClientIDFromHash is unused externally; ids are opaque and stateless.

// --- ticket PoW ---

type ticketPayload struct {
	ID         string `json:"i"`
	SiteID     string `json:"s"`
	ClientID   string `json:"c"`
	ExpiresAt  int64  `json:"e"`
	Difficulty int    `json:"d"`
	NewClient  bool   `json:"n,omitempty"`
}

func (e *Engine) signTicket(p ticketPayload) string {
	b, _ := json.Marshal(p)
	body := base64.RawURLEncoding.EncodeToString(b)
	return "vt_" + body + "." + token.HMAC(e.seed.Key("ticket/v1"), "ticket:"+body)
}

func (e *Engine) parseTicket(raw string) (*ticketPayload, string, error) {
	if len(raw) < 12 || len(raw) > 2048 || !strings.HasPrefix(raw, "vt_") {
		return nil, "", errors.New("malformed ticket")
	}
	rest := raw[3:]
	i := strings.LastIndexByte(rest, '.')
	if i <= 0 {
		return nil, "", errors.New("malformed ticket")
	}
	body, sig := rest[:i], rest[i+1:]
	want := token.HMAC(e.seed.Key("ticket/v1"), "ticket:"+body)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return nil, "", errors.New("bad ticket signature")
	}
	b, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, "", errors.New("bad ticket payload")
	}
	var p ticketPayload
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, "", errors.New("bad ticket payload")
	}
	return &p, want[:32], nil
}

// IssueTicket creates a signed, short-lived proof-of-work ticket.
func (e *Engine) IssueTicket(siteID, clientID string, now time.Time, difficulty int) TicketInfo {
	return e.issueTicket(siteID, clientID, now, difficulty, false)
}

func (e *Engine) issueTicket(siteID, clientID string, now time.Time, difficulty int, newClient bool) TicketInfo {
	if difficulty < 8 {
		difficulty = 8
	}
	if difficulty > 24 {
		difficulty = 24
	}
	p := ticketPayload{
		ID:         token.NewID("tkt", 12),
		SiteID:     siteID,
		ClientID:   clientID,
		ExpiresAt:  now.Add(120 * time.Second).Unix(),
		Difficulty: difficulty,
		NewClient:  newClient,
	}
	raw := e.signTicket(p)
	binding := "ticket:" + raw
	return TicketInfo{Ticket: raw, Algorithm: pq.PoWAlgorithm, Difficulty: p.Difficulty, ExpiresAt: p.ExpiresAt,
		Salt: base64.RawURLEncoding.EncodeToString(pq.PowSalt(binding)), MemoryKiB: pq.PowMemoryKiB(p.Difficulty), Time: pq.PoWTime, Threads: pq.PoWThreads}
}

func leadingZeroBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		for mask := byte(0x80); mask != 0 && x&mask == 0; mask >>= 1 {
			n++
		}
		break
	}
	return n
}

// VerifyTicketProof checks signature, site/client binding, expiry and PoW.
func (e *Engine) VerifyTicketProof(raw, nonce, siteID, clientID string, now time.Time) (id string, expiresAt time.Time, difficulty int, err error) {
	id, expiresAt, difficulty, _, err = e.verifyTicketDetailed(raw, nonce, siteID, clientID, now)
	return
}

func (e *Engine) verifyTicketDetailed(raw, nonce, siteID, clientID string, now time.Time) (id string, expiresAt time.Time, difficulty int, newClient bool, err error) {
	p, _, err := e.parseTicket(raw)
	if err != nil {
		return "", time.Time{}, 0, false, err
	}
	if p.SiteID != siteID || p.ClientID != clientID {
		return "", time.Time{}, 0, false, errors.New("ticket binding mismatch")
	}
	exp := time.Unix(p.ExpiresAt, 0).UTC()
	if !exp.After(now) {
		return "", time.Time{}, 0, false, errors.New("ticket expired")
	}
	if p.Difficulty < pq.PoWMinDifficulty || p.Difficulty > pq.PoWMaxDifficulty {
		return "", time.Time{}, 0, false, errors.New("unsupported ticket difficulty")
	}
	// shortcut: PoW difficulty is the Argon2id memory-cost exponent; the
	// nonce is the decimal proof derived from the single memory-hard output.
	ok, verr := pq.VerifyPow(context.Background(), "verity-ticket-v3:"+raw, "ticket:"+raw, p.Difficulty, strings.TrimSpace(nonce))
	if verr != nil {
		return "", time.Time{}, 0, false, verr
	}
	if !ok {
		return "", time.Time{}, 0, false, errors.New("insufficient proof of work")
	}
	return p.ID, exp, p.Difficulty, p.NewClient, nil
}

// --- budgets ---

func windowStart(t time.Time, d time.Duration) time.Time {
	switch d {
	case time.Hour:
		return t.Truncate(time.Hour)
	case 24 * time.Hour:
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	default:
		return t.Truncate(time.Minute)
	}
}

// checkBudget increments a persistent windowed counter and reports whether
// the count is within limit (limit <= 0 means unlimited).
func (e *Engine) checkBudget(ctx context.Context, key string, window time.Duration, limit int, now time.Time) (bool, error) {
	if limit <= 0 {
		return true, nil
	}
	n, err := e.store.IncrementUsage(ctx, key, windowStart(now, window), now)
	if err != nil {
		return false, err
	}
	return n <= limit, nil
}

func prefixBucket(ip string) string {
	ip = strings.TrimSpace(ip)
	parsed, err := netip.ParseAddr(ip)
	if err != nil {
		return "unknown"
	}
	parsed = parsed.Unmap()
	if parsed.Is4() {
		p, _ := parsed.Prefix(24)
		return "v4:" + p.String()
	}
	p, _ := parsed.Prefix(64)
	return "v6:" + p.String()
}

func (e *Engine) chargeNewClient(ctx context.Context, siteID, ip string, autoEscalate bool, now time.Time) *Error {
	pfx := prefixBucket(ip)
	checks := []struct {
		key    string
		window time.Duration
		limit  int
	}{
		{"client:new:" + siteID + ":ip:" + e.HashIP(ip) + ":min", time.Minute, 10},
		{"client:new:" + siteID + ":pfx:" + pfx + ":min", time.Minute, 20},
		{"client:new:" + siteID + ":pfx:" + pfx + ":hour", time.Hour, 100},
		{"client:new:" + siteID + ":day", 24 * time.Hour, 10000},
	}
	for _, c := range checks {
		ok, err := e.checkBudget(ctx, c.key, c.window, c.limit, now)
		if err != nil {
			e.log.Error("client budget failed", "error", err)
			return internalErr(err)
		}
		if !ok {
			e.noteAbuse(ctx, siteID, now, autoEscalate)
			return &Error{Code: CodeRateLimited, Message: "too many requests", Status: http.StatusTooManyRequests, RetryAfter: 60}
		}
	}
	return nil
}

// EffectiveActionPolicy returns the action policy applying to an action.
func EffectiveActionPolicy(cfg *domain.SiteConfig, action string) domain.ActionPolicy {
	ap := cfg.ActionPolicy.Default
	if o, ok := cfg.ActionPolicy.Actions[action]; ok {
		ap = o
	}
	if ap.MinAssurance == "" {
		ap.MinAssurance = "any"
	}
	if ap.TokenTTLSeconds <= 0 {
		ap.TokenTTLSeconds = 120
	}
	if ap.BindRemoteIP == "" {
		ap.BindRemoteIP = "off"
	}
	return ap
}

func assuranceFromPolicy(s string) int {
	switch s {
	case "pow":
		return 1
	case "interactive":
		return 2
	case "strong":
		return 3
	default:
		return 0
	}
}

func (e *Engine) enforceMintBudgets(ctx context.Context, siteID, action, ip string, autoEscalate bool, ap domain.ActionPolicy, now time.Time) *Error {
	if !e.Hardened() {
		return nil
	}
	type b struct {
		key    string
		window time.Duration
		limit  int
		retry  int
	}
	checks := []b{
		{"mint:" + siteID + ":" + action + ":min", time.Minute, ap.MaxPerMinute, 60},
		{"mint:" + siteID + ":" + action + ":hour", time.Hour, ap.MaxPerHour, 600},
		{"mint:" + siteID + ":" + action + ":day", 24 * time.Hour, ap.MaxPerDay, 3600},
	}
	if ip != "" {
		pfx := prefixBucket(ip)
		checks = append(checks,
			b{"mint:" + siteID + ":pfx:" + pfx + ":min", time.Minute, 120, 60},
			b{"mint:" + siteID + ":pfx:" + pfx + ":hour", time.Hour, 1200, 600},
			b{"mint:" + siteID + ":pfx:" + pfx + ":day", 24 * time.Hour, 5000, 3600},
		)
	}
	for _, c := range checks {
		ok, err := e.checkBudget(ctx, c.key, c.window, c.limit, now)
		if err != nil {
			e.log.Error("mint budget failed", "error", err)
			return internalErr(err)
		}
		if !ok {
			e.noteAbuse(ctx, siteID, now, autoEscalate)
			return &Error{Code: CodeRateLimited, Message: "too many requests", Status: http.StatusTooManyRequests, RetryAfter: c.retry}
		}
	}
	return nil
}

func (e *Engine) tokenTTLFor(cfg *domain.SiteConfig, action string) time.Duration {
	ttl := e.tokenTTL
	if e.Hardened() {
		ap := EffectiveActionPolicy(cfg, action)
		if d := time.Duration(ap.TokenTTLSeconds) * time.Second; d > 0 && d < ttl {
			ttl = d
		}
	}
	return ttl
}

func (e *Engine) bindRemoteIPFor(cfg *domain.SiteConfig, action, ip string) (mode, hash string) {
	if !e.Hardened() {
		return "off", ""
	}
	ap := EffectiveActionPolicy(cfg, action)
	mode = ap.BindRemoteIP
	switch mode {
	case "exact":
		hash = token.HMAC(e.seed.Key("remoteip-bind/v1"), "ipbind:exact:"+strings.TrimSpace(ip))
	case "subnet":
		hash = token.HMAC(e.seed.Key("remoteip-bind/v1"), "ipbind:subnet:"+prefixBucket(ip))
	default:
		mode = "off"
	}
	return mode, hash
}

// --- fingerprints ---

// FingerprintHash returns a keyed hash of the client fingerprint claim. The
// raw fingerprint is never stored.
func (e *Engine) FingerprintHash(fp map[string]any) string {
	if len(fp) == 0 {
		return ""
	}
	b, err := json.Marshal(fp)
	if err != nil {
		return ""
	}
	return token.HMAC(e.seed.Key("fingerprint/v1"), "fp:"+string(b))[:64]
}

func fpNumber(fp map[string]any, key string) (float64, bool) {
	if fp == nil {
		return 0, false
	}
	switch n := fp[key].(type) {
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func fingerprintSuspicious(fp map[string]any) bool {
	if fp == nil {
		return false
	}
	if wd, ok := fp["webdriver"].(bool); ok && wd {
		return true
	}
	if p, ok := fp["platform"].(string); ok && strings.Contains(strings.ToLower(p), "headless") {
		return true
	}
	if pts, _ := behaviorRisk(fp); pts >= 25 {
		return true
	}
	return false
}

// behaviorRisk reports an additive risk signal from aggregate-only widget
// interaction summaries. Missing or empty behavior data is never suspicious.
func behaviorRisk(fp map[string]any) (points int, explanation string) {
	trusted, ok := fpNumber(fp, "trusted")
	if !ok {
		return 0, ""
	}
	ptr, _ := fpNumber(fp, "ptr")
	key, _ := fpNumber(fp, "key")
	if ptr <= 0 && key <= 0 {
		return 0, ""
	}
	if trusted == 0 {
		return 25, "pointer/keyboard events observed with no trusted browser events"
	}
	if trusted > 0 && trusted < 40 {
		return 8, "low ratio of trusted browser interaction events"
	}
	return 0, ""
}

func bandRank(band string) int {
	switch band {
	case domain.BandPassive:
		return 0
	case domain.BandMonitor:
		return 1
	case domain.BandChallenge:
		return 2
	case domain.BandStrong:
		return 3
	case domain.BandBlock:
		return 4
	default:
		return -1
	}
}

func riskBandForScore(score int, th domain.RiskThresholds) (band, action string) {
	switch {
	case score < th.PassiveApprove:
		return domain.BandPassive, domain.ActionAllow
	case score < th.Monitor:
		return domain.BandMonitor, domain.ActionMonitor
	case score < th.Challenge:
		return domain.BandChallenge, domain.ActionChallenge
	case score < th.Strong:
		return domain.BandStrong, domain.ActionStrongChallenge
	default:
		return domain.BandBlock, domain.ActionBlock
	}
}

// raiseRiskBand adds points to the report score and may raise, never lower,
// the risk band according to the site's thresholds.
func raiseRiskBand(report *domain.RiskReport, cfg *domain.SiteConfig, points int) {
	if report == nil || cfg == nil || points <= 0 {
		return
	}
	score := report.Score + points
	if score > 100 {
		score = 100
	}
	if score < report.Score {
		score = report.Score
	}
	report.Score = score
	band, action := riskBandForScore(score, cfg.Risk.Thresholds)
	if bandRank(band) >= bandRank(report.Band) {
		report.Band = band
		report.Action = action
	}
}

// --- traffic modes ---

type trafficEntry struct {
	mode    string
	manual  bool
	updated time.Time
	abuse   []time.Time
	loaded  bool
	guarded int
	attack  int
}

type trafficTracker struct {
	mu      sync.Mutex
	entries map[string]*trafficEntry
}

func newTrafficTracker() *trafficTracker {
	return &trafficTracker{entries: map[string]*trafficEntry{}}
}

func (t *trafficTracker) setThresholds(siteID string, guarded, attack int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ent := t.entries[siteID]
	if ent == nil {
		ent = &trafficEntry{mode: "normal"}
		t.entries[siteID] = ent
	}
	ent.guarded, ent.attack = guarded, attack
}

func (t *trafficTracker) get(ctx context.Context, st storage.Store, siteID string, now time.Time) trafficEntry {
	t.mu.Lock()
	ent := t.entries[siteID]
	if ent == nil {
		ent = &trafficEntry{}
		t.entries[siteID] = ent
	}
	if !ent.loaded {
		mode, manual, err := st.GetSiteTraffic(ctx, siteID)
		if err == nil {
			ent.mode = mode
			ent.manual = manual
		}
		if ent.mode == "" {
			ent.mode = "normal"
		}
		ent.loaded = true
	}
	cooldown := false
	if !ent.manual && ent.mode != "normal" && !ent.updated.IsZero() && now.Sub(ent.updated) > 5*time.Minute {
		// Auto-escalated modes cool back to normal after five quiet minutes.
		cut := now.Add(-5 * time.Minute)
		recent := ent.abuse[:0]
		for _, a := range ent.abuse {
			if a.After(cut) {
				recent = append(recent, a)
			}
		}
		ent.abuse = recent
		if len(ent.abuse) == 0 {
			ent.mode = "normal"
			ent.updated = now
			cooldown = true
		}
	}
	out := *ent
	t.mu.Unlock()
	if cooldown {
		_ = st.SetSiteTraffic(ctx, siteID, "normal", false, now)
	}
	return out
}

// TrafficMode returns the current traffic mode for a site.
func (e *Engine) TrafficMode(ctx context.Context, siteID string) (mode string, auto bool) {
	ent := e.traffic.get(ctx, e.store, siteID, e.nowUTC())
	return ent.mode, !ent.manual
}

// SetTrafficMode pins a traffic mode (manual=true) or clears the override and
// resumes automatic escalation (manual=false, mode is ignored).
func (e *Engine) SetTrafficMode(ctx context.Context, siteID, mode string, manual bool, now time.Time) (string, bool, error) {
	if manual {
		switch mode {
		case "normal", "guarded", "under_attack", "block_new":
		default:
			return "", false, fmt.Errorf("invalid traffic mode %q", mode)
		}
	} else {
		mode = "normal"
	}
	if err := e.store.SetSiteTraffic(ctx, siteID, mode, manual, now); err != nil {
		return "", false, err
	}
	e.traffic.mu.Lock()
	ent := e.traffic.entries[siteID]
	if ent == nil {
		ent = &trafficEntry{}
		e.traffic.entries[siteID] = ent
	}
	ent.mode = mode
	ent.manual = manual
	ent.updated = now
	ent.abuse = nil
	ent.loaded = true
	e.traffic.mu.Unlock()
	e.audit(ctx, siteID, "admin", "traffic.mode_changed", "warn", "traffic mode changed", map[string]any{"mode": mode, "manual": manual})
	return mode, !manual, nil
}

func (e *Engine) noteAbuse(ctx context.Context, siteID string, now time.Time, autoEscalate bool) {
	if !e.Hardened() || siteID == "" {
		return
	}
	// Ensure persisted manual overrides are loaded before deciding anything.
	_ = e.traffic.get(ctx, e.store, siteID, now)
	e.traffic.mu.Lock()
	ent := e.traffic.entries[siteID]
	if ent == nil {
		ent = &trafficEntry{mode: "normal", loaded: true}
		e.traffic.entries[siteID] = ent
	}
	ent.abuse = append(ent.abuse, now)
	cut := now.Add(-time.Minute)
	keep := ent.abuse[:0]
	for _, a := range ent.abuse {
		if a.After(cut) {
			keep = append(keep, a)
		}
	}
	ent.abuse = keep
	if ent.manual || !autoEscalate {
		e.traffic.mu.Unlock()
		return
	}
	n := len(ent.abuse)
	newMode := ent.mode
	guarded, attack := ent.guarded, ent.attack
	if guarded <= 0 {
		guarded = 30
	}
	if attack <= 0 {
		attack = 120
	}
	if n >= attack {
		newMode = "under_attack"
	} else if n >= guarded {
		newMode = "guarded"
	}
	changed := newMode != ent.mode
	if changed {
		ent.mode = newMode
		ent.updated = now
	}
	mode := ent.mode
	e.traffic.mu.Unlock()
	if changed && mode != "normal" {
		_ = e.store.SetSiteTraffic(ctx, siteID, mode, false, now)
		e.audit(ctx, siteID, "system", "traffic.mode_changed", "warn", "traffic mode escalated automatically", map[string]any{"mode": mode, "abuse_per_min": n})
	}
}

// noteSuccess clears auto-escalated mode when a site has been quiet.
func (e *Engine) trafficRequirement(ctx context.Context, siteID string, now time.Time) (mode string, manual bool) {
	ent := e.traffic.get(ctx, e.store, siteID, now)
	return ent.mode, ent.manual
}

// --- integrity markers ---

// AllowCanaryHit applies a per-IP rate limit to the public marker endpoint.
func (e *Engine) AllowCanaryHit(ip string, now time.Time) bool {
	ok, _ := e.limiter.Allow("canary:ip:"+e.HashIP(ip), 30, now)
	return ok
}

// RecordIntegrityHit records a canary hit and escalates site traffic state.
// Repeated hits from the same IP for the same marker are throttled so an
// unauthenticated flood cannot grow the audit log or force escalation.
func (e *Engine) RecordIntegrityHit(ctx context.Context, tokenStr, ip string) (*domain.IntegrityMarker, int, error) {
	m, err := e.store.GetIntegrityByToken(ctx, tokenStr)
	if err != nil {
		return nil, 0, err
	}
	now := e.nowUTC()
	if m.ExpiresAt != nil && m.ExpiresAt.Before(now) {
		return nil, 0, storage.ErrNotFound
	}
	ipHash := e.HashIP(ip)
	if ok, _ := e.limiter.Allow("canary:hit:"+m.ID+":"+ipHash, 5, now); !ok {
		return m, m.Hits, nil
	}
	hits, err := e.store.RecordIntegrityHit(ctx, m.ID, now)
	if err != nil {
		return nil, 0, err
	}
	m.Hits = hits
	siteID := m.SiteID
	autoEscalate := true
	if _, cfg, cerr := e.store.GetSiteWithConfig(ctx, siteID); cerr == nil {
		autoEscalate = cfg.Traffic.AutoEscalate
	}
	e.noteAbuse(ctx, siteID, now, autoEscalate)
	e.noteAbuse(ctx, siteID, now, autoEscalate)
	e.noteAbuse(ctx, siteID, now, autoEscalate)
	e.event(ctx, "integrity_hit", ipHash, siteID, "marker="+m.ID)
	e.audit(ctx, siteID, "system", "integrity.canary_hit", "warn", "integrity marker accessed", map[string]any{
		"marker_id": m.ID, "kind": m.Kind, "hits": hits, "ip_hash": ipHash,
	})
	return m, hits, nil
}

// --- agent policy (crawler classification + rules) ---

type agentDecision struct {
	Matched           bool
	Class             string
	Crawler           string
	Verified          bool
	Action            string
	ChallengeProvider string
	Limits            domain.AgentLimits
	MatchedRule       int
}

type crawlerPattern struct {
	token string
	id    string
	class string
}

// Order matters: most specific tokens first.
var crawlerPatterns = []crawlerPattern{
	{"oai-searchbot", "oai-searchbot", "ai_search"},
	{"chatgpt-user", "chatgpt-user", "ai_search"},
	{"claude-searchbot", "claude-searchbot", "ai_search"},
	{"claude-user", "claude-user", "ai_search"},
	{"perplexitybot", "perplexitybot", "ai_search"},
	{"perplexity-user", "perplexity-user", "ai_search"},
	{"duckassistbot", "duckassistbot", "ai_search"},
	{"mistralai-user", "mistralai-user", "ai_search"},
	{"gptbot", "gptbot", "ai_training"},
	{"claudebot", "claudebot", "ai_training"},
	{"anthropic-ai", "anthropic-ai", "ai_training"},
	{"ccbot", "ccbot", "ai_training"},
	{"bytespider", "bytespider", "ai_training"},
	{"google-extended", "google-extended", "ai_training"},
	{"applebot-extended", "applebot-extended", "ai_training"},
	{"meta-externalagent", "meta-externalagent", "ai_training"},
	{"amazonbot", "amazonbot", "ai_training"},
	{"cohere-ai", "cohere-ai", "ai_training"},
	{"cohere-training-data-crawler", "cohere-training-data-crawler", "ai_training"},
	{"diffbot", "diffbot", "ai_training"},
	{"imagesiftbot", "imagesiftbot", "ai_training"},
	{"omgilibot", "omgilibot", "ai_training"},
	{"googlebot-image", "googlebot-image", "search_engine"},
	{"googlebot", "googlebot", "search_engine"},
	{"bingbot", "bingbot", "search_engine"},
	{"duckduckbot", "duckduckbot", "search_engine"},
	{"yandexbot", "yandexbot", "search_engine"},
	{"baiduspider", "baiduspider", "search_engine"},
	{"applebot", "applebot", "search_engine"},
	{"slurp", "slurp", "search_engine"},
	{"sogou", "sogou", "search_engine"},
	{"headlesschrome", "headlesschrome", "browser_automation"},
	{"playwright", "playwright", "browser_automation"},
	{"puppeteer", "puppeteer", "browser_automation"},
	{"selenium", "selenium", "browser_automation"},
	{"phantomjs", "phantomjs", "browser_automation"},
	{"python-requests", "python-requests", "http_library"},
	{"python-urllib", "python-urllib", "http_library"},
	{"go-http-client", "go-http-client", "http_library"},
	{"okhttp", "okhttp", "http_library"},
	{"curl/", "curl", "http_library"},
	{"wget/", "wget", "http_library"},
	{"node-fetch", "node-fetch", "http_library"},
	{"axios/", "axios", "http_library"},
	{"scrapy", "scrapy", "http_library"},
	{"nmap", "nmap", "scanner"},
	{"masscan", "masscan", "scanner"},
	{"zgrab", "zgrab", "scanner"},
	{"nuclei", "nuclei", "scanner"},
}

func classifyAgentUA(ua string) (class, crawler string) {
	l := strings.ToLower(ua)
	if l == "" {
		return "", ""
	}
	for _, p := range crawlerPatterns {
		if strings.Contains(l, p.token) {
			return p.class, p.id
		}
	}
	return "", ""
}

// agentVerified reports whether ip is a verified address for crawler id. It
// is wired to embedded network reputation ranges once merged; unknown ids are
// never verified.
func (e *Engine) agentVerified(id, ip string) bool {
	if id == "" || ip == "" {
		return false
	}
	if e.verifyCrawler != nil {
		return e.verifyCrawler(id, ip)
	}
	return false
}

func matchAgentRule(r domain.AgentRule, class, crawler string, verified bool) bool {
	if r.Match.Category != "" && r.Match.Category != class {
		return false
	}
	if r.Match.Crawler != "" && !strings.EqualFold(r.Match.Crawler, crawler) {
		return false
	}
	if r.Match.Verified != nil && *r.Match.Verified != verified {
		return false
	}
	return true
}

func (e *Engine) evaluateAgentPolicy(cfg *domain.SiteConfig, ua, ip string) agentDecision {
	class, crawler := "", ""
	if id, role, ok := netrep.Crawler(ua); ok {
		crawler, class = id, role
	} else {
		class, crawler = classifyAgentUA(ua)
	}
	if class == "" {
		return agentDecision{}
	}
	verified := e.agentVerified(crawler, ip)
	ap := cfg.AgentPolicy
	if !ap.Enabled {
		return agentDecision{Matched: true, Class: class, Crawler: crawler, Verified: verified, Action: "", ChallengeProvider: "auto", MatchedRule: -1}
	}
	for i, r := range ap.Rules {
		if matchAgentRule(r, class, crawler, verified) {
			return agentDecision{Matched: true, Class: class, Crawler: crawler, Verified: verified, Action: r.Action, ChallengeProvider: r.ChallengeProvider, Limits: r.Limits, MatchedRule: i}
		}
	}
	return agentDecision{Matched: true, Class: class, Crawler: crawler, Verified: verified, Action: ap.DefaultAction, ChallengeProvider: ap.DefaultChallengeProvider, MatchedRule: -1}
}

// SimulationClassification is the caller classification returned by SimulateAgent.
type SimulationClassification struct {
	Class    string `json:"class"`
	Crawler  string `json:"crawler"`
	Verified bool   `json:"verified"`
	Hosting  bool   `json:"hosting"`
	Proxy    bool   `json:"proxy"`
}

// SimulationDecision is the policy outcome returned by SimulateAgent.
type SimulationDecision struct {
	Action            string              `json:"action"`
	ChallengeProvider string              `json:"challenge_provider"`
	MatchedRuleIndex  int                 `json:"matched_rule_index"`
	Limits            *domain.AgentLimits `json:"limits,omitempty"`
}

// SimulationResult is the admin simulator verdict for one UA/IP pair.
type SimulationResult struct {
	Classification SimulationClassification `json:"classification"`
	Decision       SimulationDecision       `json:"decision"`
	Traffic        map[string]any           `json:"traffic"`
}

// SimulateAgent classifies a synthetic request and evaluates the site's
// agent policy without creating challenges, tokens or audit rows.
func (e *Engine) SimulateAgent(ctx context.Context, siteID string, cfg *domain.SiteConfig, ua, ip string) SimulationResult {
	class, crawler := "", ""
	if id, role, ok := netrep.Crawler(ua); ok {
		crawler, class = id, role
	} else {
		class, crawler = classifyAgentUA(ua)
	}
	verified := e.agentVerified(crawler, ip)
	hostingProvider, hosting := netrep.Hosting(ip)
	_, proxy := netrep.Proxy(ip)
	ag := e.evaluateAgentPolicy(cfg, ua, ip)
	res := SimulationResult{
		Classification: SimulationClassification{
			Class: class, Crawler: crawler, Verified: verified, Hosting: hosting, Proxy: proxy,
		},
		Decision: SimulationDecision{Action: "challenge", ChallengeProvider: "auto", MatchedRuleIndex: -1},
	}
	if class != "" && ag.Matched && ag.Action != "" {
		res.Decision.Action = ag.Action
		res.Decision.ChallengeProvider = ag.ChallengeProvider
		res.Decision.MatchedRuleIndex = ag.MatchedRule
		if ag.Action == "challenge" && res.Decision.ChallengeProvider == "" {
			res.Decision.ChallengeProvider = cfg.AgentPolicy.DefaultChallengeProvider
			if res.Decision.ChallengeProvider == "" {
				res.Decision.ChallengeProvider = "pow"
			}
		}
		if ag.Action == "limited" {
			lim := ag.Limits
			if lim.PerMinute == 0 {
				lim.PerMinute = 60
			}
			if lim.PerDay == 0 {
				lim.PerDay = 10000
			}
			res.Decision.Limits = &lim
		}
	}
	mode, auto := e.TrafficMode(ctx, siteID)
	res.Traffic = map[string]any{"mode": mode, "auto": auto}
	_ = hostingProvider
	return res
}

// issuePolicyToken issues a policy token (allow/limited) for a matched agent
// rule without presenting a challenge. Limited tokens also consume quotas.
func (e *Engine) issuePolicyToken(ctx context.Context, site *domain.Site, cfg *domain.SiteConfig, ag agentDecision, action, hostname string, session *domain.Session, newSession *domain.Session, newToken string, report domain.RiskReport, now time.Time, fpHash, clientHash, ip string) (*CreateResponse, error) {
	access := "full"
	if ag.Action == "limited" {
		access = "limited"
		perMin := ag.Limits.PerMinute
		perDay := ag.Limits.PerDay
		if perMin <= 0 {
			perMin = 60
		}
		if perDay <= 0 {
			perDay = 10000
		}
		keyID := ag.Crawler
		if keyID == "" {
			keyID = ag.Class
		}
		for _, c := range []struct {
			key    string
			window time.Duration
			limit  int
		}{
			{"agent:" + site.ID + ":" + keyID + ":min", time.Minute, perMin},
			{"agent:" + site.ID + ":" + keyID + ":day", 24 * time.Hour, perDay},
		} {
			ok, err := e.checkBudget(ctx, c.key, c.window, c.limit, now)
			if err != nil {
				e.log.Error("agent quota failed", "error", err)
				return nil, internalErr(err)
			}
			if !ok {
				e.noteAbuse(ctx, site.ID, now, cfg.Traffic.AutoEscalate)
				return nil, &Error{Code: CodeAgentQuota, Message: "agent quota exceeded", Status: http.StatusTooManyRequests, RetryAfter: 60}
			}
		}
	}
	plainTok, tokHash, terr := token.NewVerificationToken()
	if terr != nil {
		return nil, internalErr(terr)
	}
	chID := token.NewID(token.PrefixChall, 16)
	ch := &domain.Challenge{
		ID: chID, SiteID: site.ID, SessionID: session.ID, Provider: "agent_policy",
		State: domain.StateCreated, Action: action, Hostname: hostname,
		Payload: json.RawMessage(`{}`), PublicPayload: json.RawMessage(`{}`),
		MaxAttempts: 1, RiskScore: report.Score, RiskBand: report.Band,
		ClientHash: clientHash, Assurance: 1,
		CreatedAt: now, ExpiresAt: now.Add(e.challengeTTL), UpdatedAt: now,
	}
	ttl := e.tokenTTL
	if d := e.tokenTTLFor(cfg, action); d < ttl {
		ttl = d
	}
	if ttl > 300*time.Second {
		ttl = 300 * time.Second
	}
	bindMode, bindHash := e.bindRemoteIPFor(cfg, action, ip)
	tok := &domain.VerificationToken{
		ID: token.NewID(token.PrefixTokenID, 12), TokenHash: tokHash, SiteID: site.ID,
		ChallengeID: chID, SessionID: session.ID, Action: action, Hostname: hostname,
		CreatedAt: now, ExpiresAt: now.Add(ttl), Assurance: 1, BindRemoteIP: bindMode, RemoteIPHash: bindHash,
		Access: access, AgentClass: ag.Class, AgentCrawler: ag.Crawler, AgentVerified: ag.Verified,
	}
	decision := e.decisionData(session.ID, chID, report)
	if fpHash != "" {
		decision["fingerprint_hash"] = fpHash
	}
	audits := []*domain.AuditLog{
		e.buildAudit(site.ID, "system", "risk.decision", "info", "risk evaluated", decision),
		e.buildAudit(site.ID, "system", "agent.policy_decision", "info", "agent policy applied", map[string]any{
			"challenge_id": chID, "class": ag.Class, "crawler": ag.Crawler, "verified": ag.Verified,
			"action": ag.Action, "access": access,
		}),
	}
	if err := e.store.CreatePassiveVerification(ctx, newSession, ch, tok, audits, now); err != nil {
		e.log.Error("policy token issue failed", "error", err)
		return nil, internalErr(err)
	}
	return &CreateResponse{
		Status: "verified", SessionToken: newToken, Token: plainTok,
		ExpiresAt: tok.ExpiresAt, Report: report,
	}, nil
}

// SignAssetAlias returns an opaque, single-use-looking image URL token for an
// asset id so public challenges never expose raw asset identifiers.
func (e *Engine) SignAssetAlias(assetID string) string {
	var nonce [9]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ""
	}
	body := assetID + "|" + base64.RawURLEncoding.EncodeToString(nonce[:])
	enc := base64.RawURLEncoding.EncodeToString([]byte(body))
	sig := token.HMAC(e.seed.Key("asset-alias/v1"), enc)[:64]
	return "alt_" + enc + "." + sig
}

// ResolveAssetAlias verifies an opaque asset alias and returns the asset id.
func (e *Engine) ResolveAssetAlias(alias string) (string, bool) {
	if len(alias) < 15 || !strings.HasPrefix(alias, "alt_") || len(alias) > 512 {
		return "", false
	}
	rest := alias[4:]
	i := strings.LastIndexByte(rest, '.')
	if i <= 0 {
		return "", false
	}
	enc, sig := rest[:i], rest[i+1:]
	want := token.HMAC(e.seed.Key("asset-alias/v1"), enc)[:64]
	if subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", false
	}
	parts := strings.SplitN(string(b), "|", 2)
	if len(parts) != 2 || parts[0] == "" {
		return "", false
	}
	return parts[0], true
}

// AllowArenaStats rate-limits the public stats endpoint per IP.
func (e *Engine) AllowArenaStats(ip string, now time.Time) bool {
	ok, _ := e.limiter.Allow("arena:ip:"+e.HashIP(ip), 60, now)
	return ok
}
