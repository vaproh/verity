package useragent_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/risk/collectors/useragent"
)

const chromeWindowsUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func byName(signals []domain.Signal) map[string]domain.Signal {
	m := make(map[string]domain.Signal, len(signals))
	for _, s := range signals {
		m[s.Name] = s
	}
	return m
}

func TestCollectMalformedInputs(t *testing.T) {
	inputs := []*domain.RiskInput{
		nil,
		{},
		{Request: domain.RequestMeta{UserAgent: "   "}},
		{Request: domain.RequestMeta{UserAgent: "asdfghjkl!!!!"}},
		{Request: domain.RequestMeta{UserAgent: strings.Repeat("A", 100000)}},
		{Request: domain.RequestMeta{UserAgent: "Mozilla/5.0 (Windows NT 10.0)", Header: http.Header{}}},
		{Request: domain.RequestMeta{UserAgent: ";();;[]/()", Header: http.Header{"Sec-Ch-Ua-Platform": {`"???"`}}}},
	}
	for i, in := range inputs {
		signals := useragent.Collect(in)
		if len(signals) != 7 {
			t.Fatalf("input %d: got %d signals, want 7", i, len(signals))
		}
		for _, s := range signals {
			if s.Name == "" || s.Category != domain.CategoryUserAgent || s.Confidence < 0 || s.Confidence > 1 {
				t.Fatalf("input %d: invalid signal %+v", i, s)
			}
			if !s.Available && (s.Points != 0 || s.Disposition != domain.DispositionUnknown) {
				t.Fatalf("input %d: unavailable signal not neutral: %+v", i, s)
			}
		}
	}
}

func TestMissingAndMalformedUA(t *testing.T) {
	m := byName(useragent.Collect(&domain.RiskInput{}))
	if s := m["ua.present"]; !s.Available || s.Disposition != domain.DispositionSuspicious || s.Points != 70 || s.Value != "missing" {
		t.Fatalf("missing ua.present = %+v", s)
	}
	if s := m["ua.browser"]; !s.Available || s.Disposition != domain.DispositionSuspicious || s.Value != "unknown" {
		t.Fatalf("missing ua.browser = %+v", s)
	}
	if s := m["ua.os"]; s.Disposition != domain.DispositionNormal || s.Points != 0 {
		t.Fatalf("missing ua.os = %+v", s)
	}

	junk := byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: "asdfghjkl!!!!"}}))
	if s := junk["ua.present"]; !s.Available || s.Disposition != domain.DispositionSuspicious || s.Points != 12 || s.Value != "malformed" {
		t.Fatalf("junk ua.present = %+v", s)
	}
	if s := junk["ua.browser"]; s.Points != 8 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("junk ua.browser = %+v", s)
	}
}

func TestAutomationIdentifiers(t *testing.T) {
	ids := []string{"HeadlessChrome/120.0", "PhantomJS/2.1", "puppeteer", "Playwright", "Selenium", "WebDriver", "Cypress"}
	for _, id := range ids {
		c := useragent.Classify("Mozilla/5.0 (X11; Linux x86_64) " + id)
		if !c.Automation || c.AutomationID == "" {
			t.Fatalf("%q not detected as automation: %+v", id, c)
		}
		signals := byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: "Mozilla/5.0 " + id}}))
		if s := signals["ua.automation"]; !s.Available || s.Disposition != domain.DispositionSuspicious || s.Points != 40 || s.Confidence != 0.9 || s.Value != c.AutomationID {
			t.Fatalf("%q ua.automation = %+v", id, s)
		}
	}
	if c := useragent.Classify("Mozilla/5.0 Electron/28.0.0 Chrome/120.0.0.0"); c.Automation {
		t.Fatalf("Electron must not be classified as automation: %+v", c)
	}
}

func TestHTTPLibrariesAndCrawlers(t *testing.T) {
	libs := []string{
		"python-requests/2.32.3", "Python-urllib/3.11", "python-httpx/0.27", "httpx/0.27", "aiohttp/3.9",
		"Go-http-client/2.0", "curl/8.4.0", "Wget/1.21.4", "Java/17.0.1", "okhttp/4.12.0",
		"Apache-HttpClient/4.5.14", "axios/1.6.2", "node-fetch/3.0", "undici/5.28", "libwww-perl/6.72",
		"PostmanRuntime/7.36", "HTTPie/3.2", "reqwest/0.11", "Dart/3.2 (dart:io)", "Deno/1.40", "bun/1.0.20",
	}
	for _, ua := range libs {
		c := useragent.Classify(ua)
		if !c.HTTPLibrary {
			t.Fatalf("%q not detected as HTTP library: %+v", ua, c)
		}
		m := byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: ua}}))
		if s := m["ua.http_library"]; !s.Available || s.Disposition != domain.DispositionSuspicious || s.Points != 30 || s.Confidence != 0.9 {
			t.Fatalf("%q ua.http_library = %+v", ua, s)
		}
	}

	// scrapy matches both scrapy (HTTP library) and the substring "scrapy"; it
	// must be classified as an HTTP library first and not as a crawler.
	scrapy := byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: "Scrapy/2.11.0 (+https://scrapy.org)"}}))
	if s := scrapy["ua.http_library"]; s.Disposition != domain.DispositionSuspicious || s.Points != 30 || s.Value != "scrapy" {
		t.Fatalf("scrapy http_library = %+v", s)
	}
	if s := scrapy["ua.crawler"]; s.Disposition != domain.DispositionNormal || s.Points != 0 {
		t.Fatalf("scrapy crawler = %+v, want normal 0", s)
	}

	crawlers := []string{
		"Mozilla/5.0 (compatible; Googlebot/2.1)", "bingbot/2.0", "YandexBot/3.0", "DuckDuckBot/1.0",
		"Baiduspider/2.0", "Slurp/3.0", "SemrushBot/7", "AhrefsBot/7", "MJ12bot/v1.4", "DotBot/1.2",
		"PetalBot", "Applebot/0.1", "facebookexternalhit/1.1", "Twitterbot/1.0", "LinkedInBot/1.0",
		"Slackbot-LinkExpanding", "Discordbot/2.0", "TelegramBot", "WhatsApp/2.0", "UptimeRobot/2.0",
		"Pingdom.com_bot", "statuscake",
	}
	for _, ua := range crawlers {
		m := byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: ua}}))
		if s := m["ua.crawler"]; !s.Available || s.Disposition != domain.DispositionUnknown || s.Points != 10 || s.Confidence != 0.8 || s.Value == "" || s.Value == "none" {
			t.Fatalf("%q ua.crawler = %+v", ua, s)
		}
	}
}

func TestBrowserAndOSClassification(t *testing.T) {
	cases := []struct {
		ua      string
		browser string
		os      string
		mobile  bool
	}{
		{chromeWindowsUA, "chrome", "windows", false},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0", "edge", "windows", false},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0", "opera", "windows", false},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0", "firefox", "linux", false},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15", "safari", "macos", false},
		{"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36", "chrome", "android", true},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1", "safari", "ios", true},
		{"Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", "chrome", "chromeos", false},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64; Trident/7.0; rv:11.0) like Gecko", "ie", "windows", false},
		{"Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 (KHTML, like Gecko) CustomBrowser/1.0", "other", "windows", false},
	}
	for _, tc := range cases {
		c := useragent.Classify(tc.ua)
		if c.Browser != tc.browser || c.OS != tc.os || c.Mobile != tc.mobile {
			t.Fatalf("%q: got browser=%s os=%s mobile=%v, want %s %s %v", tc.ua, c.Browser, c.OS, c.Mobile, tc.browser, tc.os, tc.mobile)
		}
		if c.Malformed {
			t.Fatalf("%q flagged malformed", tc.ua)
		}
	}

	known := byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: chromeWindowsUA}}))
	if s := known["ua.browser"]; s.Value != "chrome" || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("chrome ua.browser = %+v", s)
	}
	if s := known["ua.os"]; s.Value != "windows" || s.Points != 0 {
		t.Fatalf("chrome ua.os = %+v", s)
	}
	// Browser-like UA with unknown OS is mildly suspicious.
	custom := byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: "Mozilla/5.0 (UnknownOS 1.0) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"}}))
	if s := custom["ua.os"]; s.Disposition != domain.DispositionSuspicious || s.Points != 5 || s.Confidence != 0.5 {
		t.Fatalf("unknown OS browser UA = %+v", s)
	}
}

func TestConsistencyClientHints(t *testing.T) {
	h := http.Header{}
	m := byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: chromeWindowsUA, Header: h}}))
	if s := m["ua.consistency"]; s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
		t.Fatalf("no hints consistency = %+v", s)
	}

	h.Set("Sec-CH-UA-Platform", `"Windows"`)
	h.Set("Sec-CH-UA-Mobile", "?0")
	m = byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: chromeWindowsUA, Header: h}}))
	if s := m["ua.consistency"]; !s.Available || s.Points != 0 || s.Value != "consistent" || s.Disposition != domain.DispositionNormal {
		t.Fatalf("consistent hints = %+v", s)
	}

	h.Set("Sec-CH-UA-Platform", `"macOS"`)
	m = byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: chromeWindowsUA, Header: h}}))
	if s := m["ua.consistency"]; !s.Available || s.Points != 15 || s.Confidence != 0.8 || s.Disposition != domain.DispositionSuspicious || s.Value != "mismatch:platform" {
		t.Fatalf("platform mismatch = %+v", s)
	}

	android := "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
	h = http.Header{}
	h.Set("Sec-CH-UA-Platform", `"Android"`)
	h.Set("Sec-CH-UA-Mobile", "?0")
	m = byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: android, Header: h}}))
	if s := m["ua.consistency"]; s.Value != "mismatch:mobile" || s.Points != 15 {
		t.Fatalf("mobile mismatch = %+v", s)
	}

	h = http.Header{}
	h.Set("Sec-CH-UA-Platform", `"Linux"`)
	m = byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0", Header: h}}))
	if s := m["ua.consistency"]; s.Disposition != domain.DispositionNormal || s.Value != "consistent" {
		t.Fatalf("linux/hint = %+v", s)
	}
	// Linux is loosely compatible with Chrome OS hints.
	h.Set("Sec-CH-UA-Platform", `"Chrome OS"`)
	m = byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0", Header: h}}))
	if s := m["ua.consistency"]; s.Disposition != domain.DispositionNormal {
		t.Fatalf("linux/chromeos hint = %+v", s)
	}
}

func TestGeneratedBotTokens(t *testing.T) {
	// AI crawlers and fetchers (crawler-user-agents tags ai-crawler / ai-user-fetch).
	aiBots := []string{
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot",
		"Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
		"Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
		"CCBot/2.0 (https://commoncrawl.org/faq/)",
		"Mozilla/5.0 (Linux; Android 5.0) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 (compatible; Bytespider; spider-feedback@bytedance.com)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; Amazonbot/0.1; +https://developer.amazon.com/support/amazonbot",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
		"Mozilla/5.0 (compatible; Google-Extended/1.0)",
		"Mozilla/5.0 (compatible; Meta-ExternalAgent/1.1; +https://developers.facebook.com/docs/sharing/webmasters/crawler)",
		"Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)",
		"Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
		"Mozilla/5.0 (compatible; CCBot/2.0; +https://commoncrawl.org/faq/)",
	}
	for _, ua := range aiBots {
		c := useragent.Classify(ua)
		if !c.Crawler || c.CrawlerID == "" {
			t.Fatalf("AI bot %q not classified as crawler: %+v", ua, c)
		}
		if c.HTTPLibrary {
			t.Fatalf("AI bot %q misclassified as HTTP library (%s)", ua, c.HTTPLibraryID)
		}
		m := byName(useragent.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: ua}}))
		if s := m["ua.crawler"]; s.Points != 10 || s.Disposition != domain.DispositionUnknown || s.Value == "none" {
			t.Fatalf("AI bot %q ua.crawler = %+v", ua, s)
		}
	}

	// Additional automation markers and scanners/libraries from the dataset.
	for _, ua := range []string{
		"Mozilla/5.0 (X11; Linux x86_64) HtmlUnit/3.5",
		"Mozilla/5.0 (Windows NT 10.0) jsdom/22.1.0",
		"Mozilla/5.0 (Windows NT 10.0) Google-Agent",
	} {
		c := useragent.Classify(ua)
		if !c.Automation || c.AutomationID == "" {
			t.Fatalf("%q not detected as automation: %+v", ua, c)
		}
	}
	for _, ua := range []string{
		"colly - https://github.com/gocolly/colly/v2",
		"HTTrack/3.49-2",
		"Mechanize/2.9.0",
		"Mozilla/5.0 (compatible; Nikto/2.5.0)",
		"sqlmap/1.8#stable (https://sqlmap.org)",
	} {
		c := useragent.Classify(ua)
		if !c.Crawler && !c.HTTPLibrary && !c.Automation {
			t.Fatalf("scanner/library %q not recognized: %+v", ua, c)
		}
	}

	// Clean mainstream browsers must stay clean: no automation, library or crawler match.
	for _, ua := range []string{
		chromeWindowsUA,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
	} {
		c := useragent.Classify(ua)
		if c.Automation || c.HTTPLibrary || c.Crawler {
			t.Fatalf("clean browser %q misclassified: %+v", ua, c)
		}
	}
}

func BenchmarkClassifyCleanChrome(b *testing.B) {
	for i := 0; i < b.N; i++ {
		_ = useragent.Classify(chromeWindowsUA)
	}
}

func BenchmarkClassifyCrawler(b *testing.B) {
	ua := "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot"
	for i := 0; i < b.N; i++ {
		_ = useragent.Classify(ua)
	}
}
