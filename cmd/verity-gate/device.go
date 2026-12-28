package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/vaproh/verity/internal/pq"
)

const (
	deviceHeaderName             = "X-Verity-Device"
	deviceTokenPrefix            = "vd_"
	deviceMACLabel               = "verity-gate-device-v1:"
	deviceCheckPath              = "/api/v1/gate/device-check"
	deviceCheckTimeout           = 2 * time.Second
	deviceCheckMaxBody           = 64 << 10
	defaultDeviceCheckTTLSeconds = 30
	deviceCacheMaxEntries        = 4096
	networkWindowMaxEntries      = 4096
)

type devicePayload struct {
	ID    string `json:"id"`
	Host  string `json:"host"`
	Label string `json:"label"`
	Exp   int64  `json:"exp"`
	Mode  string `json:"mode"`
}

func validateEndpointURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("must be an http(s) URL with a host")
	}
	if u.User != nil {
		return errors.New("must not contain credentials")
	}
	return nil
}

func stripHostPort(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}

func sameHostname(a, b string) bool {
	a, b = stripHostPort(a), stripHostPort(b)
	return a != "" && a == b
}

func (g *gate) validateDeviceToken(ctx context.Context, token, wantMode, reqHost string, now time.Time) (*devicePayload, bool) {
	secret := g.cfg.DeviceSecret
	if secret == "" || !strings.HasPrefix(token, deviceTokenPrefix) {
		return nil, false
	}
	body := strings.TrimPrefix(token, deviceTokenPrefix)
	payloadB64, sigB64, ok := strings.Cut(body, ".")
	if !ok || payloadB64 == "" || sigB64 == "" || strings.Contains(sigB64, ".") {
		return nil, false
	}
	if strings.ContainsAny(payloadB64+sigB64, "=+/ ") {
		return nil, false
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) != 64 {
		return nil, false
	}
	want := pq.MACBytes([]byte(secret), deviceMACLabel+payloadB64)
	if len(want) != len(sig) || !pq.Equal(sig, want) {
		return nil, false
	}
	var p devicePayload
	if err := json.Unmarshal(payloadRaw, &p); err != nil {
		return nil, false
	}
	if p.Exp <= now.Unix() {
		return nil, false
	}
	if p.Mode != wantMode {
		return nil, false
	}
	if strings.TrimSpace(p.Host) != "" && !sameHostname(p.Host, reqHost) {
		return nil, false
	}
	if !g.deviceCheck(ctx, token, now) {
		return nil, false
	}
	return &p, true
}

type deviceCheckEntry struct {
	active  bool
	expires time.Time
}

type deviceCheckCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]deviceCheckEntry
}

func newDeviceCheckCache(ttl time.Duration) *deviceCheckCache {
	return &deviceCheckCache{ttl: ttl, entries: map[string]deviceCheckEntry{}}
}

func (c *deviceCheckCache) get(key string, now time.Time) (bool, bool) {
	if c == nil || c.ttl <= 0 {
		return false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return false, false
	}
	if !now.Before(e.expires) {
		delete(c.entries, key)
		return false, false
	}
	return e.active, true
}

func (c *deviceCheckCache) set(key string, active bool, now time.Time) {
	if c == nil || c.ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= deviceCacheMaxEntries {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= deviceCacheMaxEntries {
			c.entries = map[string]deviceCheckEntry{}
		}
	}
	c.entries[key] = deviceCheckEntry{active: active, expires: now.Add(c.ttl)}
}

func (g *gate) deviceCheck(ctx context.Context, token string, now time.Time) bool {
	if strings.TrimSpace(g.cfg.DeviceCheckURL) == "" {
		return true
	}
	key := pq.Hash(token)
	if g.deviceChecks != nil {
		if active, ok := g.deviceChecks.get(key, now); ok {
			return active
		}
	}
	active, ok := g.fetchDeviceCheck(ctx, token)
	if !ok {
		return false
	}
	if g.deviceChecks != nil {
		g.deviceChecks.set(key, active, now)
	}
	return active
}

func (g *gate) fetchDeviceCheck(ctx context.Context, token string) (bool, bool) {
	reqCtx, cancel := context.WithTimeout(ctx, deviceCheckTimeout)
	defer cancel()
	body, err := json.Marshal(struct {
		Token string `json:"token"`
	}{Token: token})
	if err != nil {
		g.logger.Printf("device check request encoding failed")
		return false, false
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, g.cfg.DeviceCheckURL, bytes.NewReader(body))
	if err != nil {
		g.logger.Printf("device check request creation failed")
		return false, false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := g.client.Do(req)
	if err != nil {
		g.logger.Printf("device check request failed: %v", err)
		return false, false
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, deviceCheckMaxBody))
	if err != nil {
		g.logger.Printf("device check response read failed")
		return false, false
	}
	if resp.StatusCode != http.StatusOK {
		g.logger.Printf("device check returned status %d", resp.StatusCode)
		return false, false
	}
	var out struct {
		Active bool `json:"active"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		g.logger.Printf("device check response decoding failed")
		return false, false
	}
	return out.Active, true
}

type networkWindow struct {
	mu      sync.Mutex
	window  time.Duration
	entries map[string]time.Time
}

func newNetworkWindow(window time.Duration) *networkWindow {
	return &networkWindow{window: window, entries: map[string]time.Time{}}
}

func (w *networkWindow) grant(ip string, now time.Time) {
	if w == nil || w.window <= 0 || ip == "" {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for k, exp := range w.entries {
		if !now.Before(exp) {
			delete(w.entries, k)
		}
	}
	if len(w.entries) >= networkWindowMaxEntries {
		w.entries = map[string]time.Time{}
	}
	w.entries[ip] = now.Add(w.window)
}

func (w *networkWindow) active(ip string, now time.Time) bool {
	if w == nil || w.window <= 0 || ip == "" {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	exp, ok := w.entries[ip]
	if !ok {
		return false
	}
	if !now.Before(exp) {
		delete(w.entries, ip)
		return false
	}
	return true
}

func splitDevicePath(path string) (token, rest string, ok bool) {
	if !strings.HasPrefix(path, "/d/") {
		return "", "", false
	}
	tail := strings.TrimPrefix(path, "/d/")
	if i := strings.IndexByte(tail, '/'); i >= 0 {
		return tail[:i], tail[i:], true
	}
	return tail, "", true
}

func redactDevicePath(path string) string {
	if !strings.HasPrefix(path, "/d/") {
		return path
	}
	rest := strings.TrimPrefix(path, "/d/")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return "/d/redacted/" + rest[i+1:]
	}
	return "/d/redacted"
}

func rewriteDeviceLocation(loc, prefix, reqHost, reqPath string) string {
	if loc == "" || prefix == "" {
		return loc
	}
	if strings.HasPrefix(loc, "/") && !strings.HasPrefix(loc, "//") {
		if hasLocationPrefix(loc, prefix) {
			return loc
		}
		return prefix + loc
	}
	u, err := url.Parse(loc)
	if err != nil {
		return loc
	}
	// Relative upstream redirects (e.g. Jellyfin "/" -> "web/") resolve
	// against the stripped upstream path before taking the device prefix.
	if u.Scheme == "" && u.Host == "" {
		if u.Path == "" && u.RawQuery == "" && u.Fragment == "" {
			return loc
		}
		if reqPath == "" || !strings.HasPrefix(reqPath, "/") {
			reqPath = "/"
		}
		resolved := (&url.URL{Path: reqPath}).ResolveReference(u)
		if hasLocationPrefix(resolved.Path, prefix) {
			return resolved.String()
		}
		resolved.Path = prefix + resolved.Path
		return resolved.String()
	}
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return loc
	}
	if !sameHostname(u.Host, reqHost) {
		return loc
	}
	if hasLocationPrefix(u.Path, prefix) {
		return loc
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.Path = prefix + u.Path
	return u.String()
}

func hasLocationPrefix(p, prefix string) bool {
	return p == prefix || strings.HasPrefix(p, prefix+"/")
}

// applyDeviceToken validates an optional device passport from the request path
// or header. handled is true when an invalid presented token was rejected.
func (g *gate) applyDeviceToken(w http.ResponseWriter, r *http.Request, now time.Time) (next *http.Request, device bool, handled bool) {
	if strings.TrimSpace(g.cfg.DeviceSecret) == "" {
		return r, false, false
	}
	if token, rest, ok := splitDevicePath(r.URL.Path); ok {
		payload, valid := g.validateDeviceToken(r.Context(), token, "url", r.Host, now)
		if !valid {
			writeVerificationRequired(w)
			return r, false, true
		}
		u := *r.URL
		if rest == "" {
			u.Path = "/"
		} else {
			u.Path = rest
		}
		u.RawPath = ""
		ctx := context.WithValue(r.Context(), gateDeviceKey, true)
		ctx = context.WithValue(ctx, gateDeviceIDKey, payload.ID)
		ctx = context.WithValue(ctx, gateDevicePrefKey, "/d/"+token)
		nr := r.WithContext(ctx)
		nr.URL = &u
		return nr, true, false
	}
	if token := strings.TrimSpace(r.Header.Get(deviceHeaderName)); token != "" {
		payload, valid := g.validateDeviceToken(r.Context(), token, "header", r.Host, now)
		if !valid {
			writeVerificationRequired(w)
			return r, false, true
		}
		ctx := context.WithValue(r.Context(), gateDeviceKey, true)
		ctx = context.WithValue(ctx, gateDeviceIDKey, payload.ID)
		return r.WithContext(ctx), true, false
	}
	return r, false, false
}
