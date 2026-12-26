// Command verity-gate is a reference reverse-proxy page gate. It requires a
// Verity verification before proxying HTML pages from an upstream web app,
// while non-HTML requests pass straight through.
package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	cookieName         = "vg_session"
	verifyPath         = "/__gate/verify"
	healthPath         = "/__gate/health"
	logoutPath         = "/__gate/logout"
	gatePrefix         = "/__gate/"
	siteVerifyPath     = "/api/v1/siteverify"
	maxVerifyBody      = 4 << 10
	maxSiteVerifyBody  = 64 << 10
	defaultTTLSeconds  = 300
	minCookieSecretLen = 32
	defaultListen      = ":8080"
	defaultAction      = "page"
	siteVerifyTimeout  = 5 * time.Second
	readHeaderTimeout  = 10 * time.Second
	idleTimeout        = 120 * time.Second
)

const usageText = `verity-gate — put a Verity verification wall in front of an upstream web app

Usage:
  verity-gate [flags]

Environment (flags override):
  VERITY_GATE_UPSTREAM         upstream origin to proxy (required), e.g. http://127.0.0.1:3000
  VERITY_GATE_LISTEN           listen address (default ":8080")
  VERITY_GATE_VERITY_URL       Verity base URL (required), e.g. https://verity.example.com
  VERITY_GATE_SITE_KEY         Verity public site key (required)
  VERITY_GATE_SECRET_KEY       Verity secret key for siteverify (required)
  VERITY_GATE_COOKIE_SECRET    cookie signing secret, 32+ bytes (default: random each startup)
  VERITY_GATE_TTL_SECONDS      gate cookie lifetime in seconds (default 300)
  VERITY_GATE_ACTION           Verity action passed to the widget and siteverify (default "page")
  VERITY_GATE_WIDGET_URL       optional widget script URL override (e.g. per-install alias)
  VERITY_GATE_VERITY_API_BASE  optional widget apiBase override (e.g. per-install alias)
  VERITY_GATE_ALLOW_LIMITED    accept siteverify access="limited" (default false)
  VERITY_GATE_TRUSTED_PROXY    trust the right-most X-Forwarded-For value for client IP (default false;
                               TRUSTED_PROXY is read as a fallback)

Flags:
`

type config struct {
	Upstream     *url.URL
	Listen       string
	VerityURL    string // normalized, no trailing slash
	SiteKey      string
	SecretKey    string
	CookieSecret []byte
	TTL          time.Duration
	Action       string
	WidgetURL    string
	APIBase      string
	AllowLimited bool
	TrustedProxy bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	cfg, err := loadConfig(args, getenv, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "verity-gate:", err)
		return 2
	}
	logger := log.New(stderr, "verity-gate: ", log.LstdFlags)
	handler, err := newGate(cfg, logger)
	if err != nil {
		fmt.Fprintln(stderr, "verity-gate:", err)
		return 2
	}
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		// No WriteTimeout: proxied responses and streams may be long-lived.
	}
	fmt.Fprintf(stdout, "verity-gate listening on %s -> %s\n", cfg.Listen, cfg.Upstream)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "verity-gate:", err)
		return 1
	}
	return 0
}

func loadConfig(args []string, getenv func(string) string, stderr io.Writer) (config, error) {
	var cfg config

	ttlDefault := defaultTTLSeconds
	if raw := strings.TrimSpace(getenv("VERITY_GATE_TTL_SECONDS")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("VERITY_GATE_TTL_SECONDS must be a positive integer")
		}
		ttlDefault = n
	}
	allowLimitedDefault, err := parseBoolEnv(getenv, "VERITY_GATE_ALLOW_LIMITED")
	if err != nil {
		return cfg, err
	}
	trustedProxyEnv := getenv("VERITY_GATE_TRUSTED_PROXY")
	if strings.TrimSpace(trustedProxyEnv) == "" {
		trustedProxyEnv = getenv("TRUSTED_PROXY")
	}
	trustedProxyDefault, err := parseBoolString(trustedProxyEnv)
	if err != nil {
		return cfg, fmt.Errorf("VERITY_GATE_TRUSTED_PROXY: %w", err)
	}

	fs := flag.NewFlagSet("verity-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usageText)
		fs.PrintDefaults()
	}

	upstream := fs.String("upstream", getenv("VERITY_GATE_UPSTREAM"), "upstream origin to proxy, e.g. http://127.0.0.1:3000 (required)")
	listen := fs.String("listen", envOr(getenv, "VERITY_GATE_LISTEN", defaultListen), "listen address")
	verityURL := fs.String("verity-url", getenv("VERITY_GATE_VERITY_URL"), "Verity base URL (required)")
	siteKey := fs.String("site-key", getenv("VERITY_GATE_SITE_KEY"), "Verity public site key (required)")
	secretKey := fs.String("secret-key", getenv("VERITY_GATE_SECRET_KEY"), "Verity secret key (required; prefer VERITY_GATE_SECRET_KEY)")
	cookieSecret := fs.String("cookie-secret", getenv("VERITY_GATE_COOKIE_SECRET"), "cookie signing secret, 32+ bytes (random if empty; prefer VERITY_GATE_COOKIE_SECRET)")
	ttlSeconds := fs.Int("ttl-seconds", ttlDefault, "gate cookie lifetime in seconds")
	action := fs.String("action", envOr(getenv, "VERITY_GATE_ACTION", defaultAction), "Verity action for the widget and siteverify")
	widgetURL := fs.String("widget-url", getenv("VERITY_GATE_WIDGET_URL"), "optional widget script URL override")
	apiBase := fs.String("api-base", getenv("VERITY_GATE_VERITY_API_BASE"), "optional widget apiBase override")
	allowLimited := fs.Bool("allow-limited", allowLimitedDefault, "accept siteverify access=\"limited\"")
	trustedProxy := fs.Bool("trusted-proxy", trustedProxyDefault, "trust the right-most X-Forwarded-For value as the client IP")

	if err := fs.Parse(args); err != nil {
		return cfg, err
	}
	if fs.NArg() > 0 {
		return cfg, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}

	target, err := parseBaseURL("upstream", *upstream)
	if err != nil {
		return cfg, err
	}
	verity, err := parseBaseURL("verity-url", *verityURL)
	if err != nil {
		return cfg, err
	}
	cfg.Upstream = target
	cfg.Listen = strings.TrimSpace(*listen)
	if cfg.Listen == "" {
		return cfg, errors.New("listen address must not be empty")
	}
	cfg.VerityURL = strings.TrimRight(verity.String(), "/")
	cfg.SiteKey = strings.TrimSpace(*siteKey)
	cfg.SecretKey = strings.TrimSpace(*secretKey)
	if cfg.SiteKey == "" {
		return cfg, errors.New("site-key is required (VERITY_GATE_SITE_KEY)")
	}
	if cfg.SecretKey == "" {
		return cfg, errors.New("secret-key is required (VERITY_GATE_SECRET_KEY)")
	}
	cfg.Action = strings.TrimSpace(*action)
	if cfg.Action == "" || len(cfg.Action) > 64 {
		return cfg, errors.New("action must be 1-64 characters")
	}
	if *ttlSeconds <= 0 {
		return cfg, errors.New("ttl-seconds must be positive")
	}
	cfg.TTL = time.Duration(*ttlSeconds) * time.Second

	cfg.CookieSecret = []byte(*cookieSecret)
	if len(cfg.CookieSecret) == 0 {
		cfg.CookieSecret = make([]byte, minCookieSecretLen)
		if _, err := rand.Read(cfg.CookieSecret); err != nil {
			return cfg, fmt.Errorf("generate cookie secret: %w", err)
		}
	} else if len(cfg.CookieSecret) < minCookieSecretLen {
		return cfg, fmt.Errorf("cookie-secret must be at least %d bytes", minCookieSecretLen)
	}

	cfg.WidgetURL = strings.TrimSpace(*widgetURL)
	if cfg.WidgetURL == "" {
		cfg.WidgetURL = cfg.VerityURL + "/widget.js"
	}
	cfg.APIBase = strings.TrimSpace(*apiBase)
	if cfg.APIBase == "" {
		cfg.APIBase = cfg.VerityURL
	}
	if err := validateWidgetURL(cfg.WidgetURL); err != nil {
		return cfg, err
	}
	if _, err := parseBaseURL("api-base", cfg.APIBase); err != nil {
		return cfg, err
	}
	cfg.AllowLimited = *allowLimited
	cfg.TrustedProxy = *trustedProxy
	return cfg, nil
}

func envOr(getenv func(string) string, key, def string) string {
	if v := getenv(key); strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

func parseBoolEnv(getenv func(string) string, key string) (bool, error) {
	v, err := parseBoolString(getenv(key))
	if err != nil {
		return false, fmt.Errorf("%s: %w", key, err)
	}
	return v, nil
}

func parseBoolString(raw string) (bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false, nil
	}
	switch strings.ToLower(raw) {
	case "1", "t", "true", "yes", "y", "on":
		return true, nil
	case "0", "f", "false", "no", "n", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q", raw)
	}
}

func validateWidgetURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("widget-url is not a valid URL")
	}
	if u.Scheme == "" && u.Host == "" && strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") {
		return nil
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("widget-url must be an http(s) URL or a root-relative path")
	}
	return nil
}

func parseBaseURL(name, raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("%s must be an http(s) URL with a host", name)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s must not contain credentials", name)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s must not contain a query or fragment", name)
	}
	return u, nil
}

type gate struct {
	cfg    config
	logger *log.Logger
	proxy  *httputil.ReverseProxy
	client *http.Client
}

type contextKey string

const gateHTMLCheckKey contextKey = "verity-gate-html-check"

var errHTMLGate = errors.New("html response requires verification")

func newGate(cfg config, logger *log.Logger) (*gate, error) {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	g := &gate{
		cfg:    cfg,
		logger: logger,
		client: &http.Client{Timeout: siteVerifyTimeout},
	}
	target := cfg.Upstream
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			in, out := pr.In, pr.Out
			clientIP := forwardedFor(in, cfg.TrustedProxy)
			pr.SetURL(target)
			out.Host = in.Host
			stripCookie(out.Header, cookieName)
			out.Header.Del("Forwarded")
			out.Header.Del("X-Real-IP")
			out.Header.Set("X-Real-IP", clientIP)
			out.Header.Set("X-Forwarded-For", clientIP)
			out.Header.Set("X-Forwarded-Proto", forwardedProto(in))
			out.Header.Set("X-Forwarded-Host", in.Host)
		},
		ModifyResponse: func(resp *http.Response) error {
			ct := resp.Header.Get("Content-Type")
			if resp.StatusCode == http.StatusSwitchingProtocols {
				return nil
			}
			needsGate := resp.Request != nil && resp.Request.Context().Value(gateHTMLCheckKey) == true
			if needsGate && isHTMLContentType(ct) {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
				_ = resp.Body.Close()
				return errHTMLGate
			}
			if isHTMLContentType(ct) {
				resp.Header.Set("Cache-Control", "private, no-store")
				addVary(resp.Header, "Cookie")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, errHTMLGate) {
				g.serveWall(w, r)
				return
			}
			logger.Printf("upstream proxy error: %v", err)
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "bad gateway", http.StatusBadGateway)
		},
	}
	g.proxy = proxy
	return g, nil
}

func (g *gate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case healthPath:
		g.health(w, r)
		return
	case verifyPath:
		g.verify(w, r)
		return
	case logoutPath:
		g.logout(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, gatePrefix) {
		http.NotFound(w, r)
		return
	}
	validSession := hasValidSession(r, g.cfg.CookieSecret, time.Now())
	if isHTMLRequest(r) && !validSession {
		g.serveWall(w, r)
		return
	}
	if !validSession && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		// Response gating applies to every unauthenticated GET/HEAD, including
		// requests carrying Upgrade headers. Real protocol upgrades answer 101
		// with a non-HTML content type; an upstream that ignores the bogus
		// upgrade and returns text/html gets the verification wall instead.
		r = r.WithContext(context.WithValue(r.Context(), gateHTMLCheckKey, true))
	}
	g.proxy.ServeHTTP(w, r)
}

func isHTMLContentType(raw string) bool {
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		mediaType = strings.TrimSpace(strings.ToLower(strings.Split(raw, ";")[0]))
	}
	return mediaType == "text/html" || mediaType == "application/xhtml+xml"
}

// isHTMLRequest reports whether a request is a page navigation that should be
// gated. Non-GET/HEAD methods and protocol upgrades always pass through.
func isHTMLRequest(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if r.Header.Get("Upgrade") != "" {
		return false
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") {
		return true
	}
	if hasExtension(r.URL.Path) {
		return false
	}
	trimmed := strings.TrimSpace(accept)
	return trimmed == "" || trimmed == "*/*"
}

func hasExtension(p string) bool {
	base := p[strings.LastIndex(p, "/")+1:]
	return strings.Contains(base, ".")
}

func hasValidSession(r *http.Request, secret []byte, now time.Time) bool {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	return validSessionValue(secret, c.Value, now)
}

func signSession(secret []byte, exp int64) string {
	expStr := strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(expStr))
	return expStr + "." + hex.EncodeToString(mac.Sum(nil))
}

func validSessionValue(secret []byte, value string, now time.Time) bool {
	expStr, sigHex, ok := strings.Cut(value, ".")
	if !ok || expStr == "" || sigHex == "" {
		return false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || exp <= now.Unix() {
		return false
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(expStr))
	return subtle.ConstantTimeCompare(sig, mac.Sum(nil)) == 1
}

func stripCookie(h http.Header, name string) {
	lines := h.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	kept := make([]string, 0, len(lines))
	for _, line := range lines {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			n, _, _ := strings.Cut(part, "=")
			if strings.TrimSpace(n) == name {
				continue
			}
			kept = append(kept, part)
		}
	}
	h.Del("Cookie")
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}

func addVary(h http.Header, value string) {
	for _, line := range h.Values("Vary") {
		for _, part := range strings.Split(line, ",") {
			if strings.EqualFold(strings.TrimSpace(part), value) || strings.TrimSpace(part) == "*" {
				return
			}
		}
	}
	if existing := h.Get("Vary"); existing != "" {
		h.Set("Vary", existing+", "+value)
	} else {
		h.Set("Vary", value)
	}
}

func forwardedFor(r *http.Request, trustedProxy bool) string {
	if trustedProxy {
		values := r.Header.Values("X-Forwarded-For")
		for i := len(values) - 1; i >= 0; i-- {
			parts := strings.Split(values[i], ",")
			for j := len(parts) - 1; j >= 0; j-- {
				candidate := strings.TrimSpace(parts[j])
				if candidate == "" {
					continue
				}
				if ip := net.ParseIP(candidate); ip != nil {
					return ip.String()
				}
				return remoteHost(r.RemoteAddr)
			}
		}
	}
	return remoteHost(r.RemoteAddr)
}

func forwardedProto(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if xfp := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); xfp != "" {
		return strings.ToLower(xfp)
	}
	return "http"
}

func remoteHost(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}

func clientIP(r *http.Request, trustedProxy bool) string {
	ip := forwardedFor(r, trustedProxy)
	if parsed := net.ParseIP(ip); parsed != nil {
		return parsed.String()
	}
	return ip
}

func requestIsHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	return strings.EqualFold(proto, "https")
}

func (g *gate) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeJSON(w, http.StatusMethodNotAllowed, okBody{OK: false})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, "ok\n")
	}
}

func (g *gate) logout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writeJSON(w, http.StatusMethodNotAllowed, okBody{OK: false})
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsHTTPS(r),
	})
	writeJSON(w, http.StatusOK, okBody{OK: true})
}

type okBody struct {
	OK bool `json:"ok"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// sameOrigin rejects cross-origin browser requests. A missing Origin header is
// allowed for non-browser clients (curl/server-to-server); browsers cannot send
// application/json cross-origin without a CORS preflight, which this endpoint
// never grants.
func sameOrigin(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return false
	}
	if !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if xfp := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); xfp != "" {
		scheme = strings.ToLower(xfp)
	}
	return strings.EqualFold(u.Scheme, scheme)
}

func (g *gate) verify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, okBody{OK: false})
		return
	}
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, okBody{OK: false})
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, okBody{OK: false})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVerifyBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSON(w, http.StatusRequestEntityTooLarge, okBody{OK: false})
			return
		}
		writeJSON(w, http.StatusBadRequest, okBody{OK: false})
		return
	}
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, okBody{OK: false})
		return
	}
	if strings.TrimSpace(body.Token) == "" {
		writeJSON(w, http.StatusForbidden, okBody{OK: false})
		return
	}
	ip := clientIP(r, g.cfg.TrustedProxy)
	if !g.siteVerify(r.Context(), body.Token, ip) {
		writeJSON(w, http.StatusForbidden, okBody{OK: false})
		return
	}
	expires := time.Now().Add(g.cfg.TTL).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    signSession(g.cfg.CookieSecret, expires),
		Path:     "/",
		MaxAge:   int(g.cfg.TTL / time.Second),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsHTTPS(r),
	})
	writeJSON(w, http.StatusOK, okBody{OK: true})
}

type siteVerifyRequest struct {
	Secret   string `json:"secret"`
	Response string `json:"response"`
	Action   string `json:"action"`
	RemoteIP string `json:"remoteip"`
}

type siteVerifyResponse struct {
	Success   bool   `json:"success"`
	Assurance int    `json:"assurance"`
	Access    string `json:"access"`
}

func (g *gate) siteVerify(ctx context.Context, token, remoteIP string) bool {
	payload, err := json.Marshal(siteVerifyRequest{
		Secret:   g.cfg.SecretKey,
		Response: token,
		Action:   g.cfg.Action,
		RemoteIP: remoteIP,
	})
	if err != nil {
		g.logger.Printf("siteverify request encoding failed")
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.cfg.VerityURL+siteVerifyPath, bytes.NewReader(payload))
	if err != nil {
		g.logger.Printf("siteverify request creation failed")
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		g.logger.Printf("siteverify request failed: %v", err)
		return false
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSiteVerifyBody))
	if err != nil {
		g.logger.Printf("siteverify response read failed")
		return false
	}
	if resp.StatusCode != http.StatusOK {
		g.logger.Printf("siteverify returned status %d", resp.StatusCode)
		return false
	}
	var out siteVerifyResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		g.logger.Printf("siteverify response decoding failed")
		return false
	}
	if !out.Success || out.Assurance < 1 {
		return false
	}
	switch out.Access {
	case "", "full":
		return true
	case "limited":
		return g.cfg.AllowLimited
	default:
		return false
	}
}

type wallData struct {
	Nonce      string
	WidgetURL  string
	SiteKey    string
	Action     string
	APIBase    string
	VerifyPath string
}

var wallTemplate = template.Must(template.New("wall").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Verify you are human</title>
<style>
:root { color-scheme: light dark; --bg: #f4f5f8; --card: #fff; --fg: #15181e; --muted: #515866; --border: #d7dbe3; }
@media (prefers-color-scheme: dark) { :root { --bg: #101217; --card: #1a1d24; --fg: #f1f3f7; --muted: #aab1be; --border: #2c313b; } }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 1rem; background: var(--bg); color: var(--fg); font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; }
main { width: min(100%, 26rem); padding: 1.75rem; background: var(--card); border: 1px solid var(--border); border-radius: 12px; }
h1 { margin: 0 0 .5rem; font-size: 1.25rem; line-height: 1.3; }
p { margin: 0 0 1rem; color: var(--muted); font-size: .95rem; line-height: 1.5; }
#verity-gate { min-height: 78px; margin-bottom: .75rem; }
#verity-gate-status { min-height: 1.5em; margin: 0; }
a { color: inherit; }
noscript p { color: var(--fg); }
</style>
</head>
<body>
<main>
<h1>Verify you are human</h1>
<p>Complete the verification below to continue to this page.</p>
<div id="verity-gate" data-sitekey="{{.SiteKey}}" data-action="{{.Action}}" data-api-base="{{.APIBase}}" data-verify-url="{{.VerifyPath}}"></div>
<p id="verity-gate-status" role="status" aria-live="polite"></p>
<noscript><p>JavaScript is required to complete verification. Enable JavaScript and reload this page.</p></noscript>
</main>
<script src="{{.WidgetURL}}" nonce="{{.Nonce}}"></script>
<script nonce="{{.Nonce}}">
(function () {
  "use strict";
  var root = document.getElementById("verity-gate");
  var statusEl = document.getElementById("verity-gate-status");
  function setStatus(msg) { if (statusEl) { statusEl.textContent = msg; } }
  function render() {
    if (!window.Verity || typeof window.Verity.render !== "function") {
      setStatus("Verification could not be loaded. Reload the page and try again.");
      return;
    }
    window.Verity.render(root, {
      sitekey: root.getAttribute("data-sitekey"),
      action: root.getAttribute("data-action"),
      apiBase: root.getAttribute("data-api-base"),
      callback: function (token) {
        setStatus("Checking verification...");
        fetch(root.getAttribute("data-verify-url"), {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: token })
        }).then(function (res) {
          return res.json().catch(function () { return {}; }).then(function (data) {
            if (!res.ok || !data || data.ok !== true) {
              throw new Error("verification rejected");
            }
            setStatus("Verified. Loading page...");
            window.location.reload();
          });
        }).catch(function () {
          setStatus("Verification was not accepted. Reload the page and try again.");
        });
      },
      expired: function () {
        setStatus("Verification expired. Reload the page and try again.");
      },
      error: function () {
        setStatus("Verification failed to load. Reload the page and try again.");
      }
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", render);
  } else {
    render();
  }
})();
</script>
</body>
</html>
`))

func (g *gate) serveWall(w http.ResponseWriter, r *http.Request) {
	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		g.logger.Printf("wall nonce generation failed: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce := hex.EncodeToString(nonceBytes)
	csp := buildWallCSP(nonce, g.cfg.WidgetURL, g.cfg.APIBase)
	var buf bytes.Buffer
	data := wallData{
		Nonce:      nonce,
		WidgetURL:  g.cfg.WidgetURL,
		SiteKey:    g.cfg.SiteKey,
		Action:     g.cfg.Action,
		APIBase:    g.cfg.APIBase,
		VerifyPath: verifyPath,
	}
	if err := wallTemplate.Execute(&buf, data); err != nil {
		g.logger.Printf("wall render failed: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

func buildWallCSP(nonce, widgetURL, apiBase string) string {
	scriptOrigin := originOf(widgetURL)
	apiOrigin := originOf(apiBase)
	scriptSrc := "'self'"
	if scriptOrigin != "" {
		scriptSrc += " " + scriptOrigin
	}
	scriptSrc += " 'nonce-" + nonce + "'"
	connectSrc := "'self'"
	if apiOrigin != "" {
		connectSrc += " " + apiOrigin
	}
	imgSrc := "'self' data:"
	mediaSrc := "data:"
	if apiOrigin != "" {
		imgSrc += " " + apiOrigin
		mediaSrc += " " + apiOrigin
	}
	parts := []string{
		"default-src 'none'",
		"script-src " + scriptSrc,
		"connect-src " + connectSrc,
		"style-src 'self' 'unsafe-inline'",
		"img-src " + imgSrc,
		"media-src " + mediaSrc,
		"worker-src blob:",
		"base-uri 'none'",
		"form-action 'self'",
		"object-src 'none'",
	}
	if apiOrigin != "" {
		parts = append(parts, "frame-src "+apiOrigin)
	}
	return strings.Join(parts, "; ")
}

func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
