package verity

import (
	"mime"
	"net"
	"net/http"
	"strings"
)

// TokenFromRequest extracts a verification token from r. Order: cfg.TokenSource,
// X-Verity-Token header, Authorization: Bearer <token>, then the form/query
// field (cfg.TokenField, default "verity_token"). Form bodies are only parsed
// for non-JSON requests up to 1 MiB.
func TokenFromRequest(r *http.Request, cfg Config) string {
	if r == nil {
		return ""
	}
	if cfg.TokenSource != nil {
		if tok := strings.TrimSpace(cfg.TokenSource(r)); tok != "" {
			return tok
		}
	}
	if tok := strings.TrimSpace(r.Header.Get("X-Verity-Token")); tok != "" {
		return tok
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if scheme, rest, ok := strings.Cut(auth, " "); ok && strings.EqualFold(scheme, "Bearer") {
			if tok := strings.TrimSpace(rest); tok != "" {
				return tok
			}
		}
	}
	if r.ContentLength > maxFormBodyBytes {
		return ""
	}
	if isJSONRequest(r) {
		return ""
	}
	// Unknown-length (chunked) bodies cannot be checked by ContentLength, so cap
	// how much FormValue can read. An oversized body fails to parse and no token
	// is returned (fail closed).
	if r.ContentLength < 0 && r.Body != nil && r.Body != http.NoBody {
		r.Body = http.MaxBytesReader(nil, r.Body, maxFormBodyBytes)
	}
	field := cfg.TokenField
	if field == "" {
		field = defaultTokenField
	}
	return strings.TrimSpace(r.FormValue(field))
}

func isJSONRequest(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

// RemoteIP returns the client IP for r using cfg.RemoteIP when set, otherwise
// the host part of r.RemoteAddr.
func RemoteIP(r *http.Request, cfg Config) string {
	if r == nil {
		return ""
	}
	if cfg.RemoteIP != nil {
		return strings.TrimSpace(cfg.RemoteIP(r))
	}
	addr := strings.TrimSpace(r.RemoteAddr)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return strings.Trim(addr, "[]")
}
