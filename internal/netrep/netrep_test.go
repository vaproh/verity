package netrep

import "testing"

func TestHostingIPv4(t *testing.T) {
	cases := []struct {
		ip   string
		want string
	}{
		{"18.130.0.1", "aws"},
		{"34.1.208.1", "gcp"},
		{"4.144.0.1", "azure"},
		{"5.101.96.1", "digitalocean"},
		{"5.9.0.1", "hetzner"},
		{"51.38.0.1", "ovh"},
		{"40.233.0.1", "oracle"},
		{"45.33.0.1", "linode"},
		{"45.32.0.1", "vultr"},
		{"5.189.128.1", "contabo"},
		{"173.245.48.1", "cloudflare"},
	}
	for _, tc := range cases {
		got, ok := Hosting(tc.ip)
		if !ok || got != tc.want {
			t.Errorf("Hosting(%q) = (%q, %v), want (%q, true)", tc.ip, got, ok, tc.want)
		}
	}
}

func TestHostingIPv6(t *testing.T) {
	cases := []struct {
		ip   string
		want string
	}{
		{"2600:1900:8000::1", "gcp"},
		{"2a01:4f8::1", "hetzner"},
		{"2600:3c00::1", "linode"},
		{"2406:daba:f000::1", "aws"},
	}
	for _, tc := range cases {
		got, ok := Hosting(tc.ip)
		if !ok || got != tc.want {
			t.Errorf("Hosting(%q) = (%q, %v), want (%q, true)", tc.ip, got, ok, tc.want)
		}
	}
}

func TestHostingMappedAndInvalid(t *testing.T) {
	if got, ok := Hosting("::ffff:18.130.0.1"); !ok || got != "aws" {
		t.Errorf("IPv4-mapped Hosting = (%q, %v), want (aws, true)", got, ok)
	}
	for _, ip := range []string{"", "not-an-ip", "999.1.1.1", "1.2.3.4.5", "18.130.0.1/24"} {
		if got, ok := Hosting(ip); ok || got != "" {
			t.Errorf("Hosting(%q) = (%q, %v), want (\"\", false)", ip, got, ok)
		}
	}
	for _, ip := range []string{"192.0.2.1", "198.51.100.7", "2001:db8::1"} {
		if got, ok := Hosting(ip); ok || got != "" {
			t.Errorf("Hosting(%q) = (%q, %v), want (\"\", false)", ip, got, ok)
		}
	}
}

func TestHostingBoundaries(t *testing.T) {
	// 18.130.0.0/16 is AWS; adjacent addresses must not be reported.
	if p, ok := Hosting("18.129.255.255"); ok {
		t.Errorf("Hosting(18.129.255.255) = (%q, true), want miss", p)
	}
	if p, ok := Hosting("18.131.0.0"); ok {
		t.Errorf("Hosting(18.131.0.0) = (%q, true), want miss", p)
	}
	if p, ok := Hosting("18.130.255.255"); !ok || p != "aws" {
		t.Errorf("Hosting(18.130.255.255) = (%q, %v), want (aws, true)", p, ok)
	}
}

func TestProxy(t *testing.T) {
	for _, ip := range []string{"185.220.101.44", "185.220.101.49", "::ffff:185.220.101.44"} {
		kind, ok := Proxy(ip)
		if !ok || kind != "tor" {
			t.Errorf("Proxy(%q) = (%q, %v), want (tor, true)", ip, kind, ok)
		}
	}
	for _, ip := range []string{"192.0.2.1", "2001:db8::1", "185.220.102.44", "invalid", ""} {
		if kind, ok := Proxy(ip); ok || kind != "" {
			t.Errorf("Proxy(%q) = (%q, %v), want (\"\", false)", ip, kind, ok)
		}
	}
}

func TestCrawlerRoles(t *testing.T) {
	cases := []struct {
		ua   string
		id   string
		role string
	}{
		{"Mozilla/5.0 (compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot)", "oai-searchbot", "ai_search"},
		{"Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)", "chatgpt-user", "ai_search"},
		{"Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)", "perplexitybot", "ai_search"},
		{"Mozilla/5.0 (compatible; Claude-SearchBot/1.0; +https://www.anthropic.com/bot)", "claude-searchbot", "ai_search"},
		{"Mozilla/5.0 (compatible; Claude-User/1.0; +https://www.anthropic.com/bot)", "claude-user", "ai_search"},
		{"Mozilla/5.0 (compatible; DuckAssistBot/1.0; +https://duckduckgo.com/duckassistbot)", "duckassistbot", "ai_search"},

		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot", "gptbot", "ai_training"},
		{"Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "claudebot", "ai_training"},
		{"Mozilla/5.0 (compatible; anthropic-ai/1.0)", "anthropic-ai", "ai_training"},
		{"CCBot/2.0 (https://commoncrawl.org/faq/)", "ccbot", "ai_training"},
		{"Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)", "bytespider", "ai_training"},
		{"Mozilla/5.0 (compatible; Google-Extended/1.0)", "google-extended", "ai_training"},
		{"Mozilla/5.0 (compatible; Applebot-Extended/1.0)", "applebot-extended", "ai_training"},
		{"meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)", "meta-externalagent", "ai_training"},
		{"Mozilla/5.0 (compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot)", "amazonbot", "ai_training"},
		{"cohere-ai", "cohere-ai", "ai_training"},
		{"Mozilla/5.0 (compatible; Diffbot/1.0; +http://www.diffbot.com)", "diffbot", "ai_training"},
		{"Mozilla/5.0 (compatible; ImagesiftBot; +imagesift.com)", "imagesiftbot", "ai_training"},
		{"Mozilla/5.0 (compatible; Omgilibot/1.0)", "omgilibot", "ai_training"},
		{"facebookbot/1.0", "facebookbot", "ai_training"},

		{"Mozilla/5.0 (compatible; Googlebot-Image/1.0; +http://www.google.com/bot.html)", "googlebot-image", "search_engine"},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "googlebot", "search_engine"},
		{"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "bingbot", "search_engine"},
		{"DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)", "duckduckbot", "search_engine"},
		{"Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)", "yandexbot", "search_engine"},
		{"Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)", "baiduspider", "search_engine"},
		{"Mozilla/5.0 (compatible; Applebot/0.1; +http://www.apple.com/go/applebot)", "applebot", "search_engine"},
		{"Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp)", "slurp", "search_engine"},
		{"Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)", "sogou", "search_engine"},
		{"Mozilla/5.0 (compatible; Exabot/3.0; +http://www.exabot.com/go/robot)", "exabot", "search_engine"},
		{"Mozilla/5.0 (compatible; SeznamBot/3.2; +http://napoveda.seznam.cz/en/seznambot-intro/)", "seznambot", "search_engine"},

		{"Mozilla/5.0 (compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)", "perplexity-user", "ai_crawler_other"},
		{"Mozilla/5.0 (compatible; MistralAI-User/1.0; +https://mistral.ai)", "mistralai-user", "ai_crawler_other"},
		{"cohere-training-data-crawler", "cohere-training-data-crawler", "ai_crawler_other"},
		{"meta-externalfetcher/1.0", "meta-externalfetcher", "ai_crawler_other"},
	}
	for _, tc := range cases {
		id, role, ok := Crawler(tc.ua)
		if !ok || id != tc.id || role != tc.role {
			t.Errorf("Crawler(%q) = (%q, %q, %v), want (%q, %q, true)", tc.ua, id, role, ok, tc.id, tc.role)
		}
	}
}

func TestCrawlerPrecedenceAndCase(t *testing.T) {
	// More specific tokens win regardless of UA case or surrounding text.
	id, role, ok := Crawler("Mozilla/5.0 (compatible; GOOGLEBOT-IMAGE/2.0)")
	if !ok || id != "googlebot-image" || role != "search_engine" {
		t.Errorf("Googlebot-Image precedence = (%q, %q, %v)", id, role, ok)
	}
	id, role, ok = Crawler("Mozilla/5.0 (compatible; GPtBoT/1.2)")
	if !ok || id != "gptbot" || role != "ai_training" {
		t.Errorf("case-insensitive GPTBot = (%q, %q, %v)", id, role, ok)
	}
	id, role, ok = Crawler("applebot-extended/1.0")
	if !ok || id != "applebot-extended" || role != "ai_training" {
		t.Errorf("Applebot-Extended = (%q, %q, %v)", id, role, ok)
	}
	id, role, ok = Crawler("Mozilla/5.0 (compatible; Applebot/0.1)")
	if !ok || id != "applebot" || role != "search_engine" {
		t.Errorf("Applebot = (%q, %q, %v)", id, role, ok)
	}
}

func TestCrawlerUnknown(t *testing.T) {
	for _, ua := range []string{
		"",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
		"curl/8.5.0",
	} {
		if id, role, ok := Crawler(ua); ok || id != "" || role != "" {
			t.Errorf("Crawler(%q) = (%q, %q, %v), want (\"\", \"\", false)", ua, id, role, ok)
		}
	}
}

func TestVerifiedCrawler(t *testing.T) {
	cases := []struct {
		id string
		ip string
		ok bool
	}{
		{"googlebot", "66.249.66.1", true},
		{"googlebot", "2001:4860:4801:10::1", true},
		{"googlebot-image", "66.249.66.1", true},
		{"GoogleBot", "66.249.66.1", true},
		{"bingbot", "157.55.39.1", true},
		{"gptbot", "132.196.86.1", true},
		{"oai-searchbot", "104.210.140.130", true},
		{"chatgpt-user", "104.208.184.200", true},
		{"perplexitybot", "107.20.236.150", true},

		{"googlebot", "192.0.2.1", false},
		{"googlebot", "2001:db8::1", false},
		{"bingbot", "66.249.66.1", false},
		{"gptbot", "157.55.39.1", false},
		{"unknownbot", "66.249.66.1", false},
		{"", "66.249.66.1", false},
		{"googlebot", "not-an-ip", false},
		{"googlebot", "", false},
	}
	for _, tc := range cases {
		if got := VerifiedCrawler(tc.id, tc.ip); got != tc.ok {
			t.Errorf("VerifiedCrawler(%q, %q) = %v, want %v", tc.id, tc.ip, got, tc.ok)
		}
	}
}

func TestGeneratedDataNonEmpty(t *testing.T) {
	if len(hostingRanges) == 0 || len(proxyRanges) == 0 || len(verifiedRanges) == 0 {
		t.Fatal("generated data is empty")
	}
	for _, n := range hostingRanges {
		if len(n.set.v4)+len(n.set.v6) == 0 {
			t.Errorf("hosting provider %q has no ranges", n.name)
		}
	}
	for _, n := range proxyRanges {
		if len(n.set.v4)+len(n.set.v6) == 0 {
			t.Errorf("proxy kind %q has no ranges", n.name)
		}
	}
	for id, set := range verifiedRanges {
		if len(set.v4)+len(set.v6) == 0 {
			t.Errorf("verified crawler %q has no ranges", id)
		}
	}
}

func BenchmarkHostingHit(b *testing.B) {
	for b.Loop() {
		Hosting("18.130.0.1")
	}
}

func BenchmarkHostingMiss(b *testing.B) {
	for b.Loop() {
		Hosting("192.0.2.1")
	}
}

func BenchmarkHostingIPv6(b *testing.B) {
	for b.Loop() {
		Hosting("2600:1900:8000::1")
	}
}

func BenchmarkCrawlerHit(b *testing.B) {
	ua := "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot"
	for b.Loop() {
		Crawler(ua)
	}
}

func BenchmarkCrawlerMiss(b *testing.B) {
	ua := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
	for b.Loop() {
		Crawler(ua)
	}
}
