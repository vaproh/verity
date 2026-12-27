package middleware

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved / broadcast
	netip.MustParsePrefix("2001:db8::/32"), // documentation
}

// ValidatePublicHTTPSURL validates an outbound destination URL: https only,
// absolute, with a host that is not localhost or a literal non-public IP.
// Hostnames are re-resolved and checked again at dial time by the safe client.
func ValidatePublicHTTPSURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return nil, errors.New("url is required and must be at most 2048 characters")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" {
		return nil, errors.New("url must be an absolute URL")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("url must use https")
	}
	if u.User != nil {
		return nil, errors.New("url must not contain userinfo")
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return nil, errors.New("url must include a host")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return nil, errors.New("url host must be a public destination")
	}
	if addr, perr := netip.ParseAddr(host); perr == nil && !isPublicIP(addr) {
		return nil, errors.New("url host must be a public destination")
	}
	return u, nil
}

func isPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// NewSafeHTTPClient returns an HTTP client that refuses redirects, ignores
// proxies, resolves every hostname at dial time and only dials public IPs.
// This blocks SSRF to loopback/private/link-local targets and DNS rebinding.
func NewSafeHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, fmt.Errorf("resolve %s: %w", host, err)
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("resolve %s: no addresses", host)
			}
			var chosen netip.Addr
			for _, ip := range ips {
				if !isPublicIP(ip) {
					return nil, fmt.Errorf("destination %s resolved to a non-public address", host)
				}
				if !chosen.IsValid() {
					chosen = ip.Unmap()
				}
			}
			d := net.Dialer{Timeout: 5 * time.Second, KeepAlive: -1}
			return d.DialContext(ctx, network, net.JoinHostPort(chosen.String(), port))
		},
	}
	return &http.Client{
		Timeout:   12 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
