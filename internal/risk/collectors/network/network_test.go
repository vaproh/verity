package network_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/risk/collectors/network"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func loadTestSet(t *testing.T) *network.Set {
	t.Helper()
	dir := t.TempDir()
	block := writeFile(t, dir, "block.txt", "# comment\n\n203.0.113.10\n198.51.100.0/24\n2001:db8::1\n2001:db8:2::/48\n")
	block2 := writeFile(t, dir, "block2.txt", "203.0.113.10\n")
	hosting := writeFile(t, dir, "hosting.txt", "198.51.100.0/24\n")
	vpn := writeFile(t, dir, "vpn.txt", "192.0.2.5\n")
	proxy := writeFile(t, dir, "proxy.txt", "2001:db8:3::/48\n")
	set, err := network.Load([]network.Feed{
		{Name: "blocklist", Path: block, Kind: "blocklist"},
		{Name: "second-block", Path: block2, Kind: "blocklist"},
		{Name: "hosting", Path: hosting, Kind: "hosting"},
		{Name: "vpn", Path: vpn, Kind: "vpn"},
		{Name: "proxy", Path: proxy, Kind: "proxy"},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return set
}

func TestSetLookup(t *testing.T) {
	set := loadTestSet(t)

	cases := []struct {
		ip        string
		blocked   bool
		blockFeed string
		hosting   bool
		vpn       bool
		proxy     bool
	}{
		{"203.0.113.10", true, "blocklist", false, false, false},
		{"198.51.100.77", true, "blocklist", true, false, false},
		{"192.0.2.5", false, "", false, true, false},
		{"2001:db8::1", true, "blocklist", false, false, false},
		{"2001:db8:2::abcd", true, "blocklist", false, false, false},
		{"2001:db8:3::abcd", false, "", false, false, true},
		{"::ffff:203.0.113.10", true, "blocklist", false, false, false},
		{"8.8.8.8", false, "", false, false, false},
	}
	for _, tc := range cases {
		facts := set.Lookup(tc.ip)
		if !facts.FeedConfigured {
			t.Fatalf("%s: FeedConfigured = false", tc.ip)
		}
		if len(facts.FeedNames) != 5 {
			t.Fatalf("%s: FeedNames = %v, want 5 names", tc.ip, facts.FeedNames)
		}
		if facts.Blocklisted != tc.blocked || facts.BlocklistFeed != tc.blockFeed {
			t.Fatalf("%s: blocklisted = %v/%q, want %v/%q", tc.ip, facts.Blocklisted, facts.BlocklistFeed, tc.blocked, tc.blockFeed)
		}
		if facts.Hosting != tc.hosting || facts.HostingFeed != map[bool]string{true: "hosting"}[tc.hosting] {
			t.Fatalf("%s: hosting = %v/%q, want %v", tc.ip, facts.Hosting, facts.HostingFeed, tc.hosting)
		}
		if facts.VPN != tc.vpn || facts.Proxy != tc.proxy {
			t.Fatalf("%s: vpn/proxy = %v/%v, want %v/%v", tc.ip, facts.VPN, facts.Proxy, tc.vpn, tc.proxy)
		}
	}

	for _, bad := range []string{"", "not-an-ip", "999.1.1.1", "10.0.0.0/8", "fe80::1%eth0"} {
		facts := set.Lookup(bad)
		if facts.FeedConfigured || facts.Blocklisted || facts.Hosting || facts.VPN || facts.Proxy || facts.FeedNames != nil {
			t.Fatalf("invalid ip %q returned %+v, want zero facts", bad, facts)
		}
	}

	var nilSet *network.Set
	if facts := nilSet.Lookup("203.0.113.10"); facts.FeedConfigured || facts.Blocklisted || facts.FeedNames != nil {
		t.Fatalf("nil set returned %+v, want zero facts", facts)
	}
}

func TestSetFirstBlocklistFeedWins(t *testing.T) {
	dir := t.TempDir()
	wide := writeFile(t, dir, "wide.txt", "203.0.113.0/24\n")
	narrow := writeFile(t, dir, "narrow.txt", "203.0.113.10/32\n")
	set, err := network.Load([]network.Feed{
		{Name: "wide", Path: wide, Kind: "blocklist"},
		{Name: "narrow", Path: narrow, Kind: "blocklist"},
	})
	if err != nil {
		t.Fatal(err)
	}
	facts := set.Lookup("203.0.113.10")
	if !facts.Blocklisted || facts.BlocklistFeed != "wide" {
		t.Fatalf("got %+v, want first feed wide", facts)
	}
}

func TestSetLoadEmptyAndComments(t *testing.T) {
	dir := t.TempDir()
	commentOnly := writeFile(t, dir, "empty.txt", "\n# nothing here\n   \n")
	set, err := network.Load([]network.Feed{{Name: "empty", Path: commentOnly, Kind: "blocklist"}})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	facts := set.Lookup("203.0.113.10")
	if !facts.FeedConfigured || len(facts.FeedNames) != 1 || facts.FeedNames[0] != "empty" {
		t.Fatalf("got %+v, want configured with feed name", facts)
	}
	if facts.Blocklisted {
		t.Fatalf("empty feed matched: %+v", facts)
	}

	empty, err := network.Load(nil)
	if err != nil {
		t.Fatalf("Load(nil): %v", err)
	}
	if empty == nil {
		t.Fatal("Load(nil) returned nil set")
	}
	if facts := empty.Lookup("203.0.113.10"); facts.FeedConfigured {
		t.Fatalf("empty set configured: %+v", facts)
	}
}

func TestSetLoadErrors(t *testing.T) {
	dir := t.TempDir()

	badLine := writeFile(t, dir, "bad.txt", "10.0.0.1\n\nnot-an-ip\n")
	if _, err := network.Load([]network.Feed{{Name: "bad", Path: badLine, Kind: "blocklist"}}); err == nil {
		t.Fatal("expected error for invalid IP line")
	} else if !strings.Contains(err.Error(), badLine+":3") {
		t.Fatalf("error %q does not include %s:3", err, badLine)
	}

	badCIDR := writeFile(t, dir, "cidr.txt", "10.0.0.0/33\n")
	if _, err := network.Load([]network.Feed{{Name: "bad", Path: badCIDR, Kind: "blocklist"}}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	} else if !strings.Contains(err.Error(), badCIDR+":1") {
		t.Fatalf("error %q does not include %s:1", err, badCIDR)
	}

	if _, err := network.Load([]network.Feed{{Name: "missing", Path: filepath.Join(dir, "nope.txt"), Kind: "blocklist"}}); err == nil {
		t.Fatal("expected error for missing file")
	}
	if _, err := network.Load([]network.Feed{{Name: "", Path: badLine, Kind: "blocklist"}}); err == nil {
		t.Fatal("expected error for missing feed name")
	}
	if _, err := network.Load([]network.Feed{{Name: "x", Path: badLine, Kind: "bogus"}}); err == nil {
		t.Fatal("expected error for unsupported kind")
	}
}

func TestCollectNoFeedUnavailable(t *testing.T) {
	for _, in := range []*domain.RiskInput{nil, {}} {
		signals := network.Collect(in)
		if len(signals) != 3 {
			t.Fatalf("got %d signals, want 3", len(signals))
		}
		for _, s := range signals {
			if s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown || s.Category != domain.CategoryNetwork {
				t.Fatalf("signal %s = %+v, want unavailable unknown 0", s.Name, s)
			}
		}
	}
}

func TestCollectFromFacts(t *testing.T) {
	signals := network.Collect(&domain.RiskInput{
		Network: domain.NetworkFacts{
			FeedConfigured: true,
			FeedNames:      []string{"blocklist", "hosting", "vpn", "proxy"},
			Blocklisted:    true,
			BlocklistFeed:  "blocklist",
			Hosting:        true,
			HostingFeed:    "hosting",
			VPN:            true,
			Proxy:          true,
		},
	})
	byName := map[string]domain.Signal{}
	for _, s := range signals {
		byName[s.Name] = s
	}
	if s := byName["network.reputation"]; !s.Available || s.Points != 60 || s.Confidence != 0.9 || s.Value != "blocklist" || s.Disposition != domain.DispositionConfirmedAbuse {
		t.Fatalf("reputation = %+v", s)
	}
	if s := byName["network.hosting"]; !s.Available || s.Points != 8 || s.Confidence != 0.6 || s.Disposition != domain.DispositionUnknown || !strings.Contains(s.Explanation, "not proof of abuse") {
		t.Fatalf("hosting = %+v", s)
	}
	if s := byName["network.vpn_proxy"]; !s.Available || s.Points != 6 || s.Confidence != 0.6 || s.Disposition != domain.DispositionUnknown || s.Value != "vpn,proxy" || !strings.Contains(s.Explanation, "not proof of abuse") {
		t.Fatalf("vpn_proxy = %+v", s)
	}

	clean := network.Collect(&domain.RiskInput{Network: domain.NetworkFacts{FeedConfigured: true, FeedNames: []string{"blocklist"}}})
	for _, s := range clean {
		if !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
			t.Fatalf("clean signal %s = %+v, want available normal 0", s.Name, s)
		}
	}
}

func TestSetLookupIntegrationWithCollect(t *testing.T) {
	set := loadTestSet(t)
	facts := set.Lookup("203.0.113.10")
	signals := network.Collect(&domain.RiskInput{Network: facts})
	var rep domain.Signal
	for _, s := range signals {
		if s.Name == "network.reputation" {
			rep = s
		}
	}
	if !rep.Available || rep.Points != 60 || rep.Value != "blocklist" || rep.Disposition != domain.DispositionConfirmedAbuse {
		t.Fatalf("integrated reputation signal = %+v", rep)
	}
}
