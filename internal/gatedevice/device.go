// Package gatedevice signs and verifies Verity-gate device passports. A
// passport is a capability URL/token manually enrolled from the dashboard;
// it gets a native app past the gate's login protection without changing the
// app, while the app still authenticates the user normally.
package gatedevice

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/pq"
)

// Payload is the signed content of a device passport.
type Payload struct {
	ID    string `json:"id"`
	Host  string `json:"host"`
	Label string `json:"label"`
	Exp   int64  `json:"exp"`
	Mode  string `json:"mode"` // "url" or "header"
}

const macContext = "verity-gate-device-v1:"

// Sign returns the `vd_<payload>.<mac>` token for p.
func Sign(secret string, p Payload) (string, error) {
	if len(secret) < 32 {
		return "", errors.New("gate device secret is not configured")
	}
	if p.ID == "" || (p.Mode != "url" && p.Mode != "header") || p.Exp <= 0 {
		return "", errors.New("invalid device payload")
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.RawURLEncoding.EncodeToString(raw)
	sig := pq.MACBytes([]byte(secret), macContext+payloadB64)
	return "vd_" + payloadB64 + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks the token signature, expiry and basic payload fields.
func Verify(secret, token string, now time.Time) (Payload, bool) {
	var p Payload
	if len(secret) < 32 || len(token) < 40 || len(token) > 4096 || !strings.HasPrefix(token, "vd_") {
		return p, false
	}
	body := strings.TrimPrefix(token, "vd_")
	payloadB64, sigB64, ok := strings.Cut(body, ".")
	if !ok || payloadB64 == "" || sigB64 == "" {
		return p, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return p, false
	}
	want := pq.MACBytes([]byte(secret), macContext+payloadB64)
	if len(sig) != len(want) || subtle.ConstantTimeCompare(sig, want) != 1 {
		return p, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil || json.Unmarshal(raw, &p) != nil {
		return Payload{}, false
	}
	if p.ID == "" || (p.Mode != "url" && p.Mode != "header") || p.Exp <= now.Unix() {
		return Payload{}, false
	}
	return p, true
}

// Credential formats the copyable value shown to the admin.
func Credential(host, token, mode string) string {
	if mode == "url" && host != "" {
		return "https://" + strings.ToLower(host) + "/d/" + token + "/"
	}
	return token
}

// RequestHost normalizes a Host header to a bare lowercase hostname.
func RequestHost(hostHeader string) string {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") {
		if addr, err := netip.ParseAddrPort(h); err == nil {
			return addr.Addr().String()
		}
		return strings.ToLower(h)
	}
	if i := strings.LastIndexByte(h, ':'); i > 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return strings.ToLower(h)
}
