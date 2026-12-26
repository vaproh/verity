// Package middleware holds the HTTP plumbing shared by Verity's public and
// admin handlers: JSON helpers, client IP resolution, security headers,
// logging, recovery and CORS helpers.
package middleware

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Body limit errors returned by DecodeJSON.
var (
	ErrBodyTooLarge = errors.New("request body too large")
	ErrBadJSON      = errors.New("invalid JSON body")
)

// ErrorDetail is the machine-readable error payload.
type ErrorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

// ErrorBody is the consistent error envelope.
type ErrorBody struct {
	Error ErrorDetail `json:"error"`
}

// WriteJSON writes v as JSON with the given status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	buf, err := json.Marshal(v)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":{"code":"internal_error","message":"failed to encode response"}}`))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf)
}

// WriteError writes the standard error envelope.
func WriteError(w http.ResponseWriter, status int, code, message string) {
	WriteJSON(w, status, ErrorBody{Error: ErrorDetail{Code: code, Message: message}})
}

// WriteErrorDetails writes the standard error envelope with details.
func WriteErrorDetails(w http.ResponseWriter, status int, code, message string, details any) {
	WriteJSON(w, status, ErrorBody{Error: ErrorDetail{Code: code, Message: message, Details: details}})
}

// DecodeJSON decodes a single JSON value from the request body with a hard
// size limit. It rejects trailing data and malformed JSON.
func DecodeJSON(r *http.Request, maxBytes int64, dst any) error {
	if r.Body == nil {
		return ErrBadJSON
	}
	limited := http.MaxBytesReader(nil, r.Body, maxBytes)
	dec := json.NewDecoder(limited)
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return ErrBodyTooLarge
		}
		return ErrBadJSON
	}
	// Only whitespace may follow the first JSON value.
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return ErrBodyTooLarge
		}
		return ErrBadJSON
	}
	return nil
}

// ClientIP resolves the client address. Forwarding headers are honoured only
// when the direct peer is inside a configured trusted-proxy prefix.
type ClientIP struct {
	trusted []netip.Prefix
}

// NewClientIP builds a resolver from trusted proxy prefixes.
func NewClientIP(trusted []netip.Prefix) *ClientIP {
	return &ClientIP{trusted: trusted}
}

func (c *ClientIP) isTrusted(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range c.trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func peerAddr(r *http.Request) netip.Addr {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// Resolve returns the canonical client IP string (never empty unless the
// request has no usable remote address).
func (c *ClientIP) Resolve(r *http.Request) string {
	peer := peerAddr(r)
	if !peer.IsValid() {
		return ""
	}
	if !c.isTrusted(peer) {
		return peer.String()
	}
	// Walk X-Forwarded-For from right to left: the first address that is not a
	// trusted proxy is the client. Anything further left is client-controlled.
	xff := r.Header.Get("X-Forwarded-For")
	if xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			s := strings.TrimSpace(parts[i])
			if s == "" {
				continue
			}
			addr, err := netip.ParseAddr(s)
			if err != nil || !addr.IsValid() {
				// Malformed entry: stop trusting the chain.
				break
			}
			addr = addr.Unmap()
			if !c.isTrusted(addr) {
				return addr.String()
			}
		}
	}
	return peer.String()
}

// Scheme returns "https" when the request arrived over TLS or through a
// trusted proxy that terminated TLS.
func (c *ClientIP) Scheme(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	peer := peerAddr(r)
	if c.isTrusted(peer) {
		proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
		if strings.EqualFold(proto, "https") {
			return "https"
		}
	}
	return "http"
}

// RequestOrigin returns the scheme://host origin of the request itself.
func RequestOrigin(r *http.Request, scheme string) string {
	host := r.Host
	if host == "" {
		return ""
	}
	return strings.ToLower(scheme) + "://" + strings.ToLower(host)
}

// SameOrigin reports whether the browser Origin header (when present) matches
// the request's own origin. Requests without an Origin header are same-origin
// (non-browser clients).
func SameOrigin(r *http.Request, scheme string) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	o := NormalizeOrigin(origin)
	return o != "" && o == NormalizeOrigin(RequestOrigin(r, scheme))
}

// NormalizeOrigin lowercases scheme/host and strips default ports and paths.
// Returns "" for invalid or "null" origins.
func NormalizeOrigin(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "null") {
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

// OriginAllowed reports whether origin is allowed by an allowlist. An empty
// allowlist allows any http(s) origin.
func OriginAllowed(allowlist []string, origin string) bool {
	if origin == "" {
		return false
	}
	o := NormalizeOrigin(origin)
	if o == "" {
		return false
	}
	if len(allowlist) == 0 {
		return true
	}
	for _, a := range allowlist {
		if NormalizeOrigin(a) == o {
			return true
		}
	}
	return false
}

// RestrictAdminHost confines the admin console and admin API to a single
// canonical hostname. Requests on other hostnames get a redirect for admin
// pages (GET/HEAD) and a plain 404 elsewhere, so an alias hostname cannot be
// used to reach the console or its API. An empty adminHost disables the check.
func RestrictAdminHost(adminHost string) func(http.Handler) http.Handler {
	want := canonicalHost(adminHost)
	return func(next http.Handler) http.Handler {
		if want == "" {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Path
			isAdminPage := p == "/admin" || strings.HasPrefix(p, "/admin/")
			isAdminAPI := p == "/api/v1/admin" || strings.HasPrefix(p, "/api/v1/admin/")
			if (!isAdminPage && !isAdminAPI) || canonicalHost(r.Host) == want {
				next.ServeHTTP(w, r)
				return
			}
			if isAdminAPI {
				WriteError(w, http.StatusNotFound, "not_found", "endpoint not found")
				return
			}
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				scheme := "https"
				if r.TLS == nil && !strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
					scheme = "http"
				}
				http.Redirect(w, r, scheme+"://"+strings.TrimSpace(adminHost)+r.URL.RequestURI(), http.StatusFound)
				return
			}
			http.NotFound(w, r)
		})
	}
}

func canonicalHost(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.TrimSuffix(host, ".")
}

// SecurityHeaders adds baseline hardening headers to every response.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		next.ServeHTTP(w, r)
	})
}

// statusRecorder captures the response status for logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += n
	return n, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// RequestLogger logs API requests at info level (5xx at error level). Static
// assets and health checks are skipped to keep logs quiet.
func RequestLogger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Path
			if p == "/health" || p == "/api/v1/health" || strings.HasPrefix(p, "/admin") ||
				p == "/widget.js" || p == "/widget.css" || strings.HasPrefix(p, "/api/v1/widget") || p == "/favicon.svg" {
				next.ServeHTTP(w, r)
				return
			}
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w}
			next.ServeHTTP(rec, r)
			if rec.status == 0 {
				rec.status = http.StatusOK
			}
			attrs := []any{
				"method", r.Method, "path", p, "status", rec.status,
				"duration_ms", float64(time.Since(start).Microseconds()) / 1000.0,
				"bytes", rec.bytes,
			}
			if rec.status >= 500 {
				logger.Error("http request", attrs...)
			} else {
				logger.Info("http request", attrs...)
			}
		})
	}
}

// Recover converts panics into JSON 500 responses (when possible) and logs them.
func Recover(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					if rec == http.ErrAbortHandler {
						panic(rec)
					}
					logger.Error("panic recovered", "path", r.URL.Path, "panic", rec)
					// If the handler already wrote a status this write is ignored
					// by the recorder only if headers were not flushed; best effort.
					WriteError(w, http.StatusInternalServerError, "internal_error", "internal error")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// ContentTypeByExt returns a content type for embedded static files.
func ContentTypeByExt(name string) string {
	switch {
	case strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".mjs"):
		return "text/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(name, ".html"):
		return "text/html; charset=utf-8"
	case strings.HasSuffix(name, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(name, ".json"):
		return "application/json; charset=utf-8"
	case strings.HasSuffix(name, ".woff2"):
		return "font/woff2"
	case strings.HasSuffix(name, ".woff"):
		return "font/woff"
	case strings.HasSuffix(name, ".png"):
		return "image/png"
	case strings.HasSuffix(name, ".ico"):
		return "image/x-icon"
	}
	if i := strings.LastIndex(name, "."); i >= 0 {
		if ct := mime.TypeByExtension(name[i:]); ct != "" {
			return ct
		}
	}
	return "application/octet-stream"
}

// WriteRawBytes serves an in-memory asset with ETag revalidation and optional gzip.
func WriteRawBytes(w http.ResponseWriter, r *http.Request, contentType, etag string, body []byte) {
	h := w.Header()
	h.Set("Content-Type", contentType)
	h.Set("ETag", etag)
	h.Set("Cache-Control", "public, max-age=300")
	if etag != "" && r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Length", itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
