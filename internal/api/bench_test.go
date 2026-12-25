package api_test

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/vaproh/verity/internal/config"
)

// benchTweak raises limits and trusts the loopback peer so the benchmark can
// rotate X-Forwarded-For client IPs like a realistic multi-client workload.
func benchTweak() func(*config.Config) {
	return func(c *config.Config) {
		c.TrustedProxies = []string{"127.0.0.1/32", "::1/128"}
		c.Limits.ChallengePerMinuteIP = 1_000_000
		c.Limits.ChallengePerMinuteSession = 1_000_000
		c.Limits.VerifyPerMinuteIP = 1_000_000
		c.Limits.VerifyPerMinuteSession = 1_000_000
		c.Limits.SiteVerifyPerMinute = 1_000_000
		c.Limits.AdminRequestsPerMinute = 1_000_000
	}
}

var benchIPCounter atomic.Uint64

// nextBenchIP returns a fresh documentation-range 198.18.x.y address.
func nextBenchIP() string {
	n := benchIPCounter.Add(1)
	return fmt.Sprintf("198.18.%d.%d", (n>>8)&255, n&255)
}

func benchHeaders(origin, ip string) map[string]string {
	h := chromeHeaders(origin)
	h["X-Forwarded-For"] = ip
	return h
}

func BenchmarkSiteConfigAPI(b *testing.B) {
	a := newAPITest(b, benchTweak())
	csrf := a.login()
	site := a.createSite(csrf, "Bench Config", nil)
	url := "/api/v1/sites/" + site.PublicKey + "/config"
	if resp, data := a.do("GET", url, "", nil, nil); resp.StatusCode != 200 {
		b.Fatalf("warmup failed: %d %s", resp.StatusCode, data)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, data := a.do("GET", url, "", nil, nil)
		if resp.StatusCode != 200 {
			b.Fatalf("status %d: %s", resp.StatusCode, data)
		}
	}
}

func BenchmarkCreateChallengePassive(b *testing.B) {
	a := newAPITest(b, benchTweak())
	csrf := a.login()
	site := a.createSite(csrf, "Bench Passive", nil)
	payload := chromePayload(site.PublicKey)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, data := a.pubJSON("POST", "/api/v1/challenges", payload, benchHeaders("https://bench.local", nextBenchIP()))
		if resp.StatusCode != 200 {
			b.Fatalf("status %d: %s", resp.StatusCode, data)
		}
	}
}

func BenchmarkCreateChallengeBot(b *testing.B) {
	a := newAPITest(b, benchTweak())
	csrf := a.login()
	site := a.createSite(csrf, "Bench Bot", map[string]any{
		"challenge": map[string]any{"interactive_order": []string{"arithmetic"}, "arithmetic": map[string]any{"operations": []string{"add"}}},
	})
	payload := botPayload(site.PublicKey)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := botHeaders("")
		h["X-Forwarded-For"] = nextBenchIP()
		resp, data := a.pubJSON("POST", "/api/v1/challenges", payload, h)
		if resp.StatusCode != 200 {
			b.Fatalf("status %d: %s", resp.StatusCode, data)
		}
	}
}

// BenchmarkTokenVerificationIsolated measures POST /api/v1/siteverify alone.
// Tokens are minted before the timer starts; every timed request redeems one.
func BenchmarkTokenVerificationIsolated(b *testing.B) {
	a := newAPITest(b, benchTweak())
	csrf := a.login()
	site := a.createSite(csrf, "Bench Verify", nil)
	payload := chromePayload(site.PublicKey)
	tokens := make([]string, b.N)
	for i := 0; i < b.N; i++ {
		resp, data := a.pubJSON("POST", "/api/v1/challenges", payload, benchHeaders("https://bench.local", nextBenchIP()))
		if resp.StatusCode != 200 {
			b.Fatalf("prefetch challenge failed: %d %s", resp.StatusCode, data)
		}
		m := decode(b, data)
		tok, _ := m["token"].(string)
		if tok == "" {
			b.Fatalf("prefetch did not return a passive token: %s", data)
		}
		tokens[i] = tok
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := map[string]string{"X-Forwarded-For": nextBenchIP()}
		resp, data := a.pubJSON("POST", "/api/v1/siteverify", map[string]string{"secret": site.SecretKey, "response": tokens[i]}, h)
		if resp.StatusCode != 200 || !decode(b, data)["success"].(bool) {
			b.Fatalf("siteverify failed: %d %s", resp.StatusCode, data)
		}
	}
}

// BenchmarkPassiveFlow measures one complete flow: challenge creation with
// passive approval followed by token redemption.
func BenchmarkPassiveFlow(b *testing.B) {
	a := newAPITest(b, benchTweak())
	csrf := a.login()
	site := a.createSite(csrf, "Bench Flow", nil)
	payload := chromePayload(site.PublicKey)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ip := nextBenchIP()
		resp, data := a.pubJSON("POST", "/api/v1/challenges", payload, benchHeaders("https://bench.local", ip))
		if resp.StatusCode != 200 {
			b.Fatalf("challenge failed: %d %s", resp.StatusCode, data)
		}
		tok, _ := decode(b, data)["token"].(string)
		if tok == "" {
			b.Fatalf("no token: %s", data)
		}
		resp, data = a.pubJSON("POST", "/api/v1/siteverify", map[string]string{"secret": site.SecretKey, "response": tok}, map[string]string{"X-Forwarded-For": ip})
		if resp.StatusCode != 200 || !decode(b, data)["success"].(bool) {
			b.Fatalf("siteverify failed: %d %s", resp.StatusCode, data)
		}
	}
}

func BenchmarkHealth(b *testing.B) {
	a := newAPITest(b, benchTweak())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, data := a.do("GET", "/health", "", nil, nil)
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("health failed: %d %s", resp.StatusCode, data)
		}
	}
}
