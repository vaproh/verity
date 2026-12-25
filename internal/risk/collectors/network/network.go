// Package network collects optional network reputation signals and loads
// static IP/CIDR reputation feeds.
package network

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"github.com/vaproh/verity/internal/domain"
)

// Feed describes one static reputation feed file.
type Feed struct {
	Name string
	Path string
	Kind string // blocklist, hosting, vpn or proxy
}

type feedSet struct {
	name string
	v4   map[netip.Prefix]struct{}
	v6   map[netip.Prefix]struct{}
}

func (f *feedSet) add(p netip.Prefix) {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	p = p.Masked()
	if p.Addr().Is4() {
		if f.v4 == nil {
			f.v4 = make(map[netip.Prefix]struct{})
		}
		f.v4[p] = struct{}{}
		return
	}
	if f.v6 == nil {
		f.v6 = make(map[netip.Prefix]struct{})
	}
	f.v6[p] = struct{}{}
}

func (f *feedSet) contains(addr netip.Addr) bool {
	if addr.Is4() {
		if len(f.v4) == 0 {
			return false
		}
		for bits := 32; bits >= 0; bits-- {
			p, err := addr.Prefix(bits)
			if err != nil {
				continue
			}
			if _, ok := f.v4[p]; ok {
				return true
			}
		}
		return false
	}
	if len(f.v6) == 0 {
		return false
	}
	for bits := 128; bits >= 0; bits-- {
		p, err := addr.Prefix(bits)
		if err != nil {
			continue
		}
		if _, ok := f.v6[p]; ok {
			return true
		}
	}
	return false
}

// Set is an immutable collection of loaded reputation feeds.
type Set struct {
	feeds     []Feed
	blocklist []*feedSet
	hosting   []*feedSet
	vpn       []*feedSet
	proxy     []*feedSet
}

// Load reads the configured feed files. Lines may contain an IP or CIDR; blank
// lines and lines starting with '#' are ignored. Invalid entries fail with
// "file:line".
func Load(feeds []Feed) (*Set, error) {
	s := &Set{feeds: make([]Feed, 0, len(feeds))}
	for i, feed := range feeds {
		if feed.Name == "" {
			return nil, fmt.Errorf("feed %d: name is required", i)
		}
		if feed.Path == "" {
			return nil, fmt.Errorf("feed %q: path is required", feed.Name)
		}
		switch feed.Kind {
		case "blocklist", "hosting", "vpn", "proxy":
		default:
			return nil, fmt.Errorf("feed %q: unsupported kind %q", feed.Name, feed.Kind)
		}
		fs, err := loadFeedFile(feed)
		if err != nil {
			return nil, err
		}
		s.feeds = append(s.feeds, feed)
		switch feed.Kind {
		case "blocklist":
			s.blocklist = append(s.blocklist, fs)
		case "hosting":
			s.hosting = append(s.hosting, fs)
		case "vpn":
			s.vpn = append(s.vpn, fs)
		case "proxy":
			s.proxy = append(s.proxy, fs)
		}
	}
	return s, nil
}

func loadFeedFile(feed Feed) (*feedSet, error) {
	f, err := os.Open(feed.Path)
	if err != nil {
		return nil, fmt.Errorf("open feed %q: %w", feed.Name, err)
	}
	defer f.Close()

	fs := &feedSet{name: feed.Name}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p, err := parseEntry(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", feed.Path, lineNo, err)
		}
		fs.add(p)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read feed %q: %w", feed.Name, err)
	}
	return fs, nil
}

func parseEntry(line string) (netip.Prefix, error) {
	if strings.Contains(line, "/") {
		p, err := netip.ParsePrefix(line)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", line, err)
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(line)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q: %w", line, err)
	}
	if addr.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q: zone is not allowed", line)
	}
	addr = addr.Unmap()
	bits := 128
	if addr.Is4() {
		bits = 32
	}
	return netip.PrefixFrom(addr, bits), nil
}

func match(kind []*feedSet, addr netip.Addr) (string, bool) {
	for _, fs := range kind {
		if fs.contains(addr) {
			return fs.name, true
		}
	}
	return "", false
}

// Lookup returns reputation facts for ip. It is safe on a nil Set and returns
// zero facts for an invalid IP.
func (s *Set) Lookup(ip string) domain.NetworkFacts {
	if s == nil || len(s.feeds) == 0 {
		return domain.NetworkFacts{}
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" {
		return domain.NetworkFacts{}
	}
	addr = addr.Unmap()

	names := make([]string, len(s.feeds))
	for i, f := range s.feeds {
		names[i] = f.Name
	}
	facts := domain.NetworkFacts{
		FeedConfigured: true,
		FeedNames:      names,
	}
	if name, ok := match(s.blocklist, addr); ok {
		facts.Blocklisted = true
		facts.BlocklistFeed = name
	}
	if name, ok := match(s.hosting, addr); ok {
		facts.Hosting = true
		facts.HostingFeed = name
	}
	if _, ok := match(s.vpn, addr); ok {
		facts.VPN = true
	}
	if _, ok := match(s.proxy, addr); ok {
		facts.Proxy = true
	}
	return facts
}

func sig(name string, value any, conf float64, available bool, explanation, disposition string, points int) domain.Signal {
	return domain.Signal{
		Name:        name,
		Category:    domain.CategoryNetwork,
		Value:       value,
		Confidence:  conf,
		Available:   available,
		Explanation: explanation,
		Disposition: disposition,
		Points:      points,
	}
}

func unavailable(name, explanation string) domain.Signal {
	return sig(name, "unavailable", 0, false, explanation, domain.DispositionUnknown, 0)
}

// Collect returns the network reputation signals for in. Without a configured
// feed every signal is unavailable and contributes no risk.
func Collect(in *domain.RiskInput) []domain.Signal {
	var n domain.NetworkFacts
	if in != nil {
		n = in.Network
	}
	out := make([]domain.Signal, 0, 3)

	// network.reputation
	if !n.FeedConfigured {
		out = append(out, unavailable("network.reputation", "no reputation feed configured"))
	} else if n.Blocklisted {
		value := n.BlocklistFeed
		if value == "" {
			value = "blocklist"
		}
		out = append(out, sig("network.reputation", value, 0.9, true, "client IP is blocklisted by feed "+value, domain.DispositionConfirmedAbuse, 60))
	} else {
		out = append(out, sig("network.reputation", "clean", 0.6, true, "client IP is not blocklisted", domain.DispositionNormal, 0))
	}

	// network.hosting
	if !n.FeedConfigured || len(n.FeedNames) == 0 {
		out = append(out, unavailable("network.hosting", "no hosting reputation feed configured"))
	} else if n.Hosting {
		value := n.HostingFeed
		if value == "" {
			value = "hosting"
		}
		out = append(out, sig("network.hosting", value, 0.6, true, "hosting/datacenter network is not proof of abuse", domain.DispositionUnknown, 8))
	} else {
		out = append(out, sig("network.hosting", "clean", 0.5, true, "client IP is not in a hosting feed", domain.DispositionNormal, 0))
	}

	// network.vpn_proxy
	if !n.FeedConfigured {
		out = append(out, unavailable("network.vpn_proxy", "no reputation feed configured"))
	} else if n.VPN || n.Proxy {
		value := "vpn"
		switch {
		case n.VPN && n.Proxy:
			value = "vpn,proxy"
		case n.Proxy:
			value = "proxy"
		}
		out = append(out, sig("network.vpn_proxy", value, 0.6, true, "VPN/proxy is not proof of abuse", domain.DispositionUnknown, 6))
	} else {
		out = append(out, sig("network.vpn_proxy", "clean", 0.5, true, "client IP is not listed as VPN or proxy", domain.DispositionNormal, 0))
	}

	return out
}
