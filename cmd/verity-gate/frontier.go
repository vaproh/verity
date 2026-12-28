package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vaproh/verity/internal/maze"
	"github.com/vaproh/verity/internal/pq"
)

const (
	decisionVerified = "verified"
	decisionAllowed  = "allowed"
	decisionMaze     = "maze"
	decisionBlocked  = "blocked"
)

type access struct {
	action      string
	matched     bool
	reason      string
	valid       bool
	page        bool
	allowBypass bool
	challenge   bool
	needsBlock  bool
	needsMaze   bool
	decision    string
	status      int
}

func (g *gate) decisionMode() bool {
	return g.cfg.Mode == "decision" || g.cfg.Mode == "forward_auth"
}

func (g *gate) evaluatePolicy(r *http.Request) (action string, matched bool, reason string) {
	if g.policy != nil {
		for _, rule := range g.policy.Rules {
			if rule.Match.matches(r, g.cfg.TrustedProxy) {
				return rule.Action, true, "policy_" + rule.Action
			}
		}
	}
	if g.robots != nil {
		if allowed, ok := g.robots.lookup(r.UserAgent()); ok {
			if allowed {
				return "allow", true, "robots_allow"
			}
			return "block", true, "robots_disallow"
		}
	}
	return "allow", false, "default"
}

func (g *gate) evaluateAccess(r *http.Request, valid, forcePage bool) access {
	page := forcePage || isHTMLRequest(r)
	action, matched, reason := g.evaluatePolicy(r)
	acc := access{
		action:  action,
		matched: matched,
		reason:  reason,
		valid:   valid,
		page:    page,
	}
	if g.isTrustedPath(r.URL.Path) || g.isTrustedIP(r) {
		acc.allowBypass = true
		acc.decision = decisionAllowed
		if valid {
			acc.decision = decisionVerified
		}
		acc.status = http.StatusNoContent
		return acc
	}
	trustedAgent := g.isTrustedAgent(r.UserAgent())
	switch action {
	case "allow":
		if matched || trustedAgent {
			acc.allowBypass = true
			acc.decision = decisionAllowed
			if valid {
				acc.decision = decisionVerified
			}
			acc.status = http.StatusNoContent
			return acc
		}
		if valid {
			acc.decision = decisionVerified
			acc.status = http.StatusNoContent
			return acc
		}
		if page {
			acc.challenge = true
			acc.decision = decisionBlocked
			acc.status = http.StatusUnauthorized
			return acc
		}
		acc.decision = decisionAllowed
		acc.status = http.StatusNoContent
		return acc
	case "challenge":
		if valid {
			acc.decision = decisionVerified
			acc.status = http.StatusNoContent
			return acc
		}
		if g.cfg.Maze && !page {
			acc.needsMaze = true
			acc.decision = decisionMaze
			acc.status = http.StatusForbidden
			return acc
		}
		acc.challenge = true
		acc.decision = decisionBlocked
		acc.status = http.StatusUnauthorized
		return acc
	case "maze":
		if g.cfg.Maze {
			acc.needsMaze = true
			acc.decision = decisionMaze
			acc.status = http.StatusForbidden
			return acc
		}
		acc.needsBlock = true
		acc.decision = decisionBlocked
		acc.status = http.StatusForbidden
		return acc
	case "block":
		if g.cfg.Maze && (g.cfg.MazeOnBlock || !page) {
			acc.needsMaze = true
			acc.decision = decisionMaze
			acc.status = http.StatusForbidden
			return acc
		}
		acc.needsBlock = true
		acc.decision = decisionBlocked
		acc.status = http.StatusForbidden
		return acc
	}
	acc.needsBlock = true
	acc.decision = decisionBlocked
	acc.status = http.StatusForbidden
	return acc
}

func (g *gate) isTrustedPath(p string) bool {
	for _, prefix := range g.cfg.TrustedPaths {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

func (g *gate) isTrustedAgent(ua string) bool {
	if len(g.cfg.TrustedAgents) == 0 {
		return false
	}
	lower := strings.ToLower(ua)
	for _, agent := range g.cfg.TrustedAgents {
		if strings.Contains(lower, strings.ToLower(agent)) {
			return true
		}
	}
	return false
}

func (g *gate) isTrustedIP(r *http.Request) bool {
	if len(g.trustedCIDRs) == 0 {
		return false
	}
	ip := net.ParseIP(clientIP(r, g.cfg.TrustedProxy))
	if ip == nil {
		return false
	}
	for _, n := range g.trustedCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *gate) handleRequest(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	var device, handled bool
	r, device, handled = g.applyDeviceToken(w, r, now)
	if handled {
		return
	}
	validCookie := hasValidSession(r, g.cfg.CookieSecret, now)
	valid := validCookie || device
	if app, _ := r.Context().Value(gateAppKey).(*gateApp); app != nil && !device {
		if isProtectedLogin(app.Profile, r.Method, r.URL.Path) || app.matchesProtectedPath(r.URL.Path) {
			allowed := validCookie
			if !allowed && !(app.Profile == "jellyfin" && isJellyfinQuickConnectAuthorize(r.URL.Path)) {
				allowed = g.network.active(clientIP(r, g.cfg.TrustedProxy), now)
			}
			if !allowed && !isHTMLRequest(r) {
				writeVerificationRequired(w)
				return
			}
		}
	}
	acc := g.evaluateAccess(r, valid, false)
	if acc.needsBlock || acc.needsMaze || (acc.action == "challenge" && acc.matched && acc.status != http.StatusNoContent) {
		g.logFirewall(r, acc.reason)
	}
	if g.decisionMode() {
		// Decision mode forwards every normal request with a signed decision
		// header; enforcement is left to the upstream/edge middleware.
		g.serveProxy(w, r, acc.decision, false)
		return
	}
	switch {
	case acc.needsBlock:
		g.serveBlock(w)
	case acc.needsMaze:
		g.serveMazePage(w, r, http.StatusOK)
	case acc.allowBypass || acc.valid:
		g.serveProxy(w, r, acc.decision, false)
	case acc.challenge:
		g.serveWall(w, r)
	default:
		// Default allow for non-page requests: proxy, and gate an upstream
		// HTML response for unverified GET/HEAD requests.
		needsCheck := (r.Method == http.MethodGet || r.Method == http.MethodHead) && !valid
		g.serveProxy(w, r, acc.decision, needsCheck)
	}
}

func (g *gate) serveProxy(w http.ResponseWriter, r *http.Request, decision string, htmlCheck bool) {
	ctx := context.WithValue(r.Context(), gateDecisionKey, decision)
	if htmlCheck {
		ctx = context.WithValue(ctx, gateHTMLCheckKey, true)
	}
	if app, _ := ctx.Value(gateAppKey).(*gateApp); app != nil {
		ctx = context.WithValue(ctx, gateTargetKey, app.Upstream)
	} else if g.cfg.Upstream != nil {
		ctx = context.WithValue(ctx, gateTargetKey, g.cfg.Upstream)
	}
	g.proxy.ServeHTTP(w, r.WithContext(ctx))
}

func (g *gate) serveBlock(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.Error(w, "forbidden", http.StatusForbidden)
}

func (g *gate) schemeFor(r *http.Request) string {
	if requestIsHTTPS(r) {
		return "https"
	}
	return "http"
}

func (g *gate) serveMazePage(w http.ResponseWriter, r *http.Request, status int) {
	ids := g.newPoisonIDs()
	page, err := maze.Generate(maze.Request{
		Seed:        g.cfg.CookieSecret,
		Variant:     "gate",
		Host:        r.Host,
		Scheme:      g.schemeFor(r),
		Path:        r.URL.Path,
		Query:       r.URL.RawQuery,
		PoisonIDs:   ids,
		PoisonParam: poisonParam,
	})
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	h := w.Header()
	h.Set("Content-Type", page.ContentType)
	h.Set("Content-Length", strconv.Itoa(len(page.Body)))
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'self'")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(page.Body)
	}
}

func (g *gate) newPoisonIDs() []string {
	ids := make([]string, 0, 2)
	for i := 0; i < 2; i++ {
		id, err := pq.Random(12)
		if err != nil || id == "" {
			// pq.Random only fails if the OS CSPRNG fails; fall back to a
			// secret-keyed token so a response is still rendered.
			fallback := pq.MAC(g.cfg.CookieSecret, fmt.Sprintf("poison/%d/%d", time.Now().UnixNano(), i))
			id = fallback[:16]
		}
		ids = append(ids, id)
	}
	return ids
}

func (g *gate) poisonLinks(r *http.Request, ids []string) []string {
	scheme := g.schemeFor(r)
	host := r.Host
	p := r.URL.Path
	if p == "" {
		p = "/"
	}
	links := make([]string, 0, len(ids)*2)
	for _, id := range ids {
		u := url.URL{Scheme: scheme, Host: host, Path: poisonPathPrefix + id}
		links = append(links, u.String())
		vals := url.Values{}
		vals.Set(poisonParam, id)
		q := url.URL{Scheme: scheme, Host: host, Path: p, RawQuery: vals.Encode()}
		links = append(links, q.String())
	}
	return links
}

func poisonHit(r *http.Request) (string, bool) {
	if strings.HasPrefix(r.URL.Path, poisonPathPrefix) {
		id := strings.TrimPrefix(r.URL.Path, poisonPathPrefix)
		return id, true
	}
	if vals, ok := r.URL.Query()[poisonParam]; ok {
		id := ""
		if len(vals) > 0 {
			id = vals[0]
		}
		return id, true
	}
	return "", false
}

func sanitizeLogToken(raw string) string {
	raw = strings.TrimSpace(raw)
	var b strings.Builder
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || r == ' ' {
			if b.Len() > 0 {
				b.WriteByte('_')
			}
			continue
		}
		if b.Len() >= 128 {
			break
		}
		b.WriteRune(r)
	}
	if b.Len() == 0 {
		return "-"
	}
	return b.String()
}

type poisonLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	entries map[string]*poisonEntry
}

type poisonEntry struct {
	count int
	reset time.Time
}

func newPoisonLimiter(limit int, window time.Duration) *poisonLimiter {
	return &poisonLimiter{limit: limit, window: window, entries: map[string]*poisonEntry{}}
}

func (l *poisonLimiter) allow(ip string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 4096 {
		for k, e := range l.entries {
			if !now.Before(e.reset) {
				delete(l.entries, k)
			}
		}
		if len(l.entries) > 4096 {
			l.entries = make(map[string]*poisonEntry)
		}
	}
	e, ok := l.entries[ip]
	if !ok || !now.Before(e.reset) {
		e = &poisonEntry{reset: now.Add(l.window)}
		l.entries[ip] = e
	}
	if e.count >= l.limit {
		return false
	}
	e.count++
	return true
}

func (g *gate) handlePoison(w http.ResponseWriter, r *http.Request, id string) {
	ip := clientIP(r, g.cfg.TrustedProxy)
	if g.poisonLimiter.allow(ip) {
		g.logger.Printf("POISON_HIT ip=%s id=%s", ip, sanitizeLogToken(id))
		g.logFirewall(r, "poison")
	}
	if g.cfg.Maze {
		g.serveMazePage(w, r, http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	http.NotFound(w, r)
}

func (g *gate) hostAllowed(host string) bool {
	allowed := g.cfg.AllowedHosts
	if len(allowed) == 0 {
		return true
	}
	for _, entry := range allowed {
		if hostMatches(host, entry) {
			return true
		}
	}
	return false
}

func hostMatches(host, allowed string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	allowed = strings.ToLower(strings.TrimSpace(allowed))
	if host == "" || allowed == "" {
		return false
	}
	if host == allowed {
		return true
	}
	if _, _, err := net.SplitHostPort(allowed); err != nil {
		h := host
		if onlyHost, _, err := net.SplitHostPort(host); err == nil {
			h = onlyHost
		}
		a := strings.Trim(allowed, "[]")
		h = strings.Trim(h, "[]")
		return h == a
	}
	return false
}

func safeNext(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return ""
	}
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return ""
	}
	if strings.ContainsAny(raw, "\r\n\\") {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return ""
	}
	return raw
}

func (g *gate) wallPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, okBody{OK: false})
		return
	}
	g.serveWall(w, r)
}

func firstHeader(r *http.Request, names ...string) string {
	for _, name := range names {
		if v := strings.TrimSpace(r.Header.Get(name)); v != "" {
			return v
		}
	}
	return ""
}

func decisionTarget(r *http.Request) (*http.Request, bool, string) {
	rv := r.Clone(r.Context())
	u := *r.URL
	rv.URL = &u
	rawURI := firstHeader(r, "X-Original-URL", "X-Original-URI", "X-Forwarded-Uri")
	method := firstHeader(r, "X-Original-Method", "X-Forwarded-Method")
	forcedPage := true
	uri := "/"
	u.Path = "/"
	u.RawQuery = ""
	if rawURI != "" {
		if pu, err := url.Parse(rawURI); err == nil &&
			(strings.HasPrefix(rawURI, "/") || (pu.IsAbs() && (pu.Scheme == "http" || pu.Scheme == "https"))) {
			if pu.Path == "" {
				pu.Path = "/"
			}
			u.Path = pu.Path
			u.RawQuery = pu.RawQuery
			uri = u.RequestURI()
			forcedPage = false
		}
	}
	if method != "" {
		rv.Method = strings.ToUpper(method)
	} else if forcedPage {
		rv.Method = http.MethodGet
	}
	return rv, forcedPage, uri
}

func (g *gate) wallURL(r *http.Request, requestURI string) string {
	if requestURI == "" {
		requestURI = "/"
	}
	u := url.URL{
		Scheme:   g.schemeFor(r),
		Host:     r.Host,
		Path:     wallPath,
		RawQuery: "next=" + url.QueryEscape(requestURI),
	}
	return u.String()
}

func (g *gate) decision(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	target, forcedPage, requestURI := decisionTarget(r)
	valid := hasValidSession(r, g.cfg.CookieSecret, time.Now())
	acc := g.evaluateAccess(target, valid, forcedPage)
	if acc.needsBlock || acc.needsMaze || (acc.action == "challenge" && acc.matched && acc.status != http.StatusNoContent) {
		g.logFirewall(r, acc.reason)
	}
	w.Header().Set("X-Gate-Decision", acc.decision)
	switch acc.status {
	case http.StatusNoContent:
		w.WriteHeader(http.StatusNoContent)
	case http.StatusUnauthorized:
		w.Header().Set("X-Gate-Location", g.wallURL(r, requestURI))
		w.WriteHeader(http.StatusUnauthorized)
	default:
		w.WriteHeader(http.StatusForbidden)
	}
}

type firewallEntry struct {
	IP     string `json:"ip"`
	Time   string `json:"time"`
	Reason string `json:"reason"`
}

func (g *gate) logFirewall(r *http.Request, reason string) {
	path := strings.TrimSpace(g.cfg.FirewallLog)
	if path == "" {
		return
	}
	entry := firewallEntry{
		IP:     clientIP(r, g.cfg.TrustedProxy),
		Time:   time.Now().UTC().Format(time.RFC3339),
		Reason: reason,
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	g.fwMu.Lock()
	defer g.fwMu.Unlock()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		g.logger.Printf("firewall log open failed: %v", err)
		return
	}
	defer f.Close()
	if _, err := f.Write(raw); err != nil {
		g.logger.Printf("firewall log write failed: %v", err)
	}
}
