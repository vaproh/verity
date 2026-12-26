// Package useragent collects risk signals from the request User-Agent.
package useragent

import (
	"strings"

	mssola "github.com/mssola/useragent"

	"github.com/vaproh/verity/internal/domain"
)

const maxUALen = 2048

var automationIDs = []string{
	"headlesschrome",
	"phantomjs",
	"puppeteer",
	"playwright",
	"selenium",
	"webdriver",
	"cypress",
	"htmlunit",
	"slimerjs",
	"casperjs",
	"pyppeteer",
	"zombie.js",
	"jsdom",
}

// httpLibraryTokens is the ordered list of HTTP library identifiers. Longer,
// more specific tokens come before their substrings (e.g. python-httpx before httpx).
var httpLibraryTokens = []string{
	"python-requests",
	"python-urllib",
	"python-httpx",
	"apache-httpclient",
	"go-http-client",
	"node-fetch",
	"libwww-perl",
	"postmanruntime",
	"download ninja",
	"simplecrawler",
	"trafilatura",
	"crawler4j",
	"btwebclient",
	"pcore-http",
	"httpunit",
	"phpcrawl",
	"mechanize",
	"anyevent",
	"httpie",
	"httrack",
	"larbin",
	"okhttp",
	"aiohttp",
	"scrapy",
	"colly",
	"reqwest",
	"axios",
	"undici",
	"httpx",
	"ahc/",
	"wget",
	"curl",
	"java/",
	"dart",
	"deno",
	"bun/",
}

var crawlerIDs = []string{
	"facebookexternalhit",
	"googlebot",
	"bingbot",
	"yandexbot",
	"duckduckbot",
	"baiduspider",
	"semrushbot",
	"ahrefsbot",
	"mj12bot",
	"petalbot",
	"applebot",
	"twitterbot",
	"linkedinbot",
	"telegrambot",
	"discordbot",
	"slackbot",
	"whatsapp",
	"uptimerobot",
	"pingdom",
	"statuscake",
	"dotbot",
	"slurp",
}

func firstMatch(lower string, tokens []string) (string, bool) {
	for _, t := range tokens {
		if strings.Contains(lower, t) {
			return t, true
		}
	}
	return "", false
}

// buildTokenIndex buckets lowercase literal tokens by their first byte so a
// User-Agent is scanned once instead of running one strings.Contains per token.
func buildTokenIndex(tokens []string) *[256][]string {
	idx := new([256][]string)
	for _, t := range tokens {
		if t != "" {
			idx[t[0]] = append(idx[t[0]], t)
		}
	}
	return idx
}

var (
	crawlerTokenIndex    = buildTokenIndex(crawlerTokens)
	automationTokenIndex = buildTokenIndex(automationTokens)
)

// firstIndexedMatch scans an already-lowercased string left to right, testing
// only tokens that start with the byte at the current position.
func firstIndexedMatch(s string, idx *[256][]string) (string, bool) {
	for i := 0; i < len(s); i++ {
		for _, t := range idx[s[i]] {
			if len(t) <= len(s)-i && s[i:i+len(t)] == t {
				return t, true
			}
		}
	}
	return "", false
}

// Client is the shared User-Agent classification result used by the useragent
// and headers collectors.
type Client struct {
	Present       bool
	Automation    bool
	AutomationID  string
	HTTPLibrary   bool
	HTTPLibraryID string
	Crawler       bool
	CrawlerID     string
	Browser       string // chrome, firefox, safari, edge, opera, ie, other, unknown
	OS            string // windows, macos, linux, android, ios, chromeos, other, unknown
	Mobile        bool
	Malformed     bool
	BrowserLike   bool // a mainstream browser is expected to send browser headers
	Chromium      bool // chrome, edge or opera
}

func isKnownBrowser(b string) bool {
	switch b {
	case "chrome", "firefox", "safari", "edge", "opera", "ie":
		return true
	}
	return false
}

func isKnownOS(osName string) bool {
	switch osName {
	case "windows", "macos", "linux", "android", "ios", "chromeos":
		return true
	}
	return false
}

func detectBrowser(lower string) string {
	// Order matters: Edge and Opera user agents also contain Chrome tokens.
	switch {
	case strings.Contains(lower, "edg/") || strings.Contains(lower, "edga/") || strings.Contains(lower, "edgios/") || strings.Contains(lower, "edge/"):
		return "edge"
	case strings.Contains(lower, "opr/") || strings.Contains(lower, "opera"):
		return "opera"
	case strings.Contains(lower, "chrome/") || strings.Contains(lower, "chromium/") || strings.Contains(lower, "crios/"):
		return "chrome"
	case strings.Contains(lower, "firefox/") || strings.Contains(lower, "fxios/") || strings.Contains(lower, "iceweasel/"):
		return "firefox"
	case strings.Contains(lower, "msie ") || strings.Contains(lower, "trident/"):
		return "ie"
	case strings.Contains(lower, "safari/"):
		return "safari"
	case strings.HasPrefix(lower, "mozilla/"):
		return "other"
	}
	return "unknown"
}

func detectOS(lower string) string {
	switch {
	case strings.Contains(lower, "windows"):
		return "windows"
	case strings.Contains(lower, "android"):
		return "android"
	case strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad") || strings.Contains(lower, "ipod") || strings.Contains(lower, "cpu os ") || strings.Contains(lower, "cpu iphone os"):
		return "ios"
	case strings.Contains(lower, "cros") || strings.Contains(lower, "chrome os"):
		return "chromeos"
	case strings.Contains(lower, "macintosh") || strings.Contains(lower, "mac os x") || strings.Contains(lower, "mac_powerpc"):
		return "macos"
	case strings.Contains(lower, "linux") || strings.Contains(lower, "x11"):
		return "linux"
	case strings.Contains(lower, "freebsd") || strings.Contains(lower, "openbsd") || strings.Contains(lower, "netbsd") || strings.Contains(lower, "sunos") || strings.Contains(lower, "solaris"):
		return "other"
	}
	return "unknown"
}

// Classify parses the given User-Agent into a shared Client classification.
func Classify(ua string) Client {
	trimmed := strings.TrimSpace(ua)
	if trimmed == "" {
		return Client{Browser: "unknown", OS: "unknown"}
	}
	c := Client{Present: true}
	capped := trimmed
	if len(capped) > maxUALen {
		capped = capped[:maxUALen]
	}
	lower := strings.ToLower(capped)

	if id, ok := firstMatch(lower, automationIDs); ok {
		c.Automation = true
		c.AutomationID = id
	} else if id, ok := firstIndexedMatch(lower, automationTokenIndex); ok {
		c.Automation = true
		c.AutomationID = id
	}
	if id, ok := firstMatch(lower, httpLibraryTokens); ok {
		c.HTTPLibrary = true
		c.HTTPLibraryID = id
	}
	if id, ok := firstMatch(lower, crawlerIDs); ok {
		c.Crawler = true
		c.CrawlerID = id
	} else if id, ok := firstIndexedMatch(lower, crawlerTokenIndex); ok {
		c.Crawler = true
		c.CrawlerID = id
	}

	c.Browser = detectBrowser(lower)
	c.OS = detectOS(lower)

	// Fall back to mssola for browsers/OS we did not recognise ourselves.
	if !isKnownBrowser(c.Browser) || !isKnownOS(c.OS) {
		parsed := mssola.New(capped)
		if c.Browser == "unknown" {
			name, _ := parsed.Browser()
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "chrome":
				c.Browser = "chrome"
			case "firefox":
				c.Browser = "firefox"
			case "edge":
				c.Browser = "edge"
			case "opera":
				c.Browser = "opera"
			case "internet explorer":
				c.Browser = "ie"
			}
		}
		if !isKnownOS(c.OS) {
			osName := strings.ToLower(parsed.OS())
			switch {
			case strings.HasPrefix(osName, "windows"):
				c.OS = "windows"
			case strings.HasPrefix(osName, "macos") || strings.HasPrefix(osName, "mac os") || strings.HasPrefix(osName, "macintosh"):
				c.OS = "macos"
			case strings.HasPrefix(osName, "chrome os") || strings.HasPrefix(osName, "chromeos"):
				c.OS = "chromeos"
			case strings.HasPrefix(osName, "android"):
				c.OS = "android"
			case strings.HasPrefix(osName, "ios") || strings.HasPrefix(osName, "iphone") || strings.HasPrefix(osName, "ipad"):
				c.OS = "ios"
			case strings.HasPrefix(osName, "linux"):
				c.OS = "linux"
			case strings.HasPrefix(osName, "freebsd") || strings.HasPrefix(osName, "openbsd") || strings.HasPrefix(osName, "netbsd") || strings.HasPrefix(osName, "solaris"):
				c.OS = "other"
			}
		}
	}

	c.Mobile = strings.Contains(lower, "mobile") || c.OS == "ios"
	c.Chromium = c.Browser == "chrome" || c.Browser == "edge" || c.Browser == "opera"
	c.BrowserLike = isKnownBrowser(c.Browser) && !c.HTTPLibrary && !c.Crawler

	// Recognisable if it is a browser, a known tool/crawler, or claims to be Mozilla.
	recognized := c.Automation || c.HTTPLibrary || c.Crawler || isKnownBrowser(c.Browser) || isKnownOS(c.OS) || strings.HasPrefix(lower, "mozilla/")
	c.Malformed = !recognized
	return c
}

func sig(name, category string, value any, conf float64, available bool, explanation, disposition string, points int) domain.Signal {
	return domain.Signal{
		Name:        name,
		Category:    category,
		Value:       value,
		Confidence:  conf,
		Available:   available,
		Explanation: explanation,
		Disposition: disposition,
		Points:      points,
	}
}

// Collect returns the User-Agent risk signals for in. It never panics on
// malformed input and never mutates in.
func Collect(in *domain.RiskInput) []domain.Signal {
	var ua string
	if in != nil {
		ua = in.Request.UserAgent
	}
	c := Classify(ua)
	cat := domain.CategoryUserAgent
	out := make([]domain.Signal, 0, 7)

	// ua.present
	switch {
	case !c.Present:
		out = append(out, sig("ua.present", cat, "missing", 0.9, true, "User-Agent header is missing or empty", domain.DispositionSuspicious, 70))
	case c.Malformed:
		out = append(out, sig("ua.present", cat, "malformed", 0.6, true, "User-Agent is present but not recognizable as a browser, tool or crawler", domain.DispositionSuspicious, 12))
	default:
		out = append(out, sig("ua.present", cat, "present", 0.5, true, "User-Agent is present", domain.DispositionNormal, 0))
	}

	// ua.automation
	if c.Automation {
		out = append(out, sig("ua.automation", cat, c.AutomationID, 0.9, true, "User-Agent contains automation identifier "+c.AutomationID, domain.DispositionSuspicious, 40))
	} else {
		v := "none"
		expl := "no automation identifier in User-Agent"
		if !c.Present {
			v = "unknown"
			expl = "no User-Agent to inspect"
		}
		out = append(out, sig("ua.automation", cat, v, 0.5, true, expl, domain.DispositionNormal, 0))
	}

	// ua.http_library
	if c.HTTPLibrary {
		out = append(out, sig("ua.http_library", cat, c.HTTPLibraryID, 0.9, true, "User-Agent identifies an HTTP library or CLI client: "+c.HTTPLibraryID, domain.DispositionSuspicious, 30))
	} else {
		out = append(out, sig("ua.http_library", cat, "none", 0.5, true, "not an HTTP library client", domain.DispositionNormal, 0))
	}

	// ua.crawler (HTTP libraries win when a UA matches both, e.g. httpx/scrapy)
	if c.HTTPLibrary {
		out = append(out, sig("ua.crawler", cat, "none", 0.5, true, "classified as HTTP library", domain.DispositionNormal, 0))
	} else if c.Crawler {
		out = append(out, sig("ua.crawler", cat, c.CrawlerID, 0.8, true, "known crawler/bot User-Agent: "+c.CrawlerID+" (not malicious by itself)", domain.DispositionUnknown, 10))
	} else {
		out = append(out, sig("ua.crawler", cat, "none", 0.5, true, "not a known crawler", domain.DispositionNormal, 0))
	}

	// ua.browser
	if isKnownBrowser(c.Browser) {
		out = append(out, sig("ua.browser", cat, c.Browser, 0.5, true, "recognized browser: "+c.Browser, domain.DispositionNormal, 0))
	} else {
		out = append(out, sig("ua.browser", cat, c.Browser, 0.6, true, "browser could not be identified as a mainstream browser", domain.DispositionSuspicious, 8))
	}

	// ua.os
	if isKnownOS(c.OS) || c.OS == "other" {
		out = append(out, sig("ua.os", cat, c.OS, 0.5, true, "operating system: "+c.OS, domain.DispositionNormal, 0))
	} else if isKnownBrowser(c.Browser) {
		out = append(out, sig("ua.os", cat, c.OS, 0.5, true, "unknown operating system with a browser-like User-Agent", domain.DispositionSuspicious, 5))
	} else {
		out = append(out, sig("ua.os", cat, c.OS, 0.5, true, "operating system could not be determined", domain.DispositionNormal, 0))
	}

	// ua.consistency
	platform := ""
	mobileHint := ""
	if in != nil && in.Request.Header != nil {
		platform = strings.TrimSpace(in.Request.Header.Get("Sec-CH-UA-Platform"))
		mobileHint = strings.TrimSpace(in.Request.Header.Get("Sec-CH-UA-Mobile"))
	}
	if platform == "" && mobileHint == "" {
		out = append(out, sig("ua.consistency", cat, "unavailable", 0, false, "no Sec-CH-UA-Platform or Sec-CH-UA-Mobile client hints to compare", domain.DispositionUnknown, 0))
	} else if !c.Present {
		out = append(out, sig("ua.consistency", cat, "unavailable", 0, false, "no User-Agent to compare with client hints", domain.DispositionUnknown, 0))
	} else {
		reasons := make([]string, 0, 2)
		if platform != "" {
			hintPlat := normalizePlatform(platform)
			if hintPlat != "" && !platformMatches(c.OS, hintPlat) {
				reasons = append(reasons, "platform")
			}
		}
		if mobileHint != "" && (mobileHint == "?1" || mobileHint == "?0") {
			uaMobile := c.Mobile
			hintMobile := mobileHint == "?1"
			if uaMobile != hintMobile {
				reasons = append(reasons, "mobile")
			}
		}
		if len(reasons) > 0 {
			out = append(out, sig("ua.consistency", cat, "mismatch:"+strings.Join(reasons, ","), 0.8, true, "User-Agent disagrees with client hints: "+strings.Join(reasons, ", "), domain.DispositionSuspicious, 15))
		} else {
			out = append(out, sig("ua.consistency", cat, "consistent", 0.5, true, "User-Agent is consistent with client hints", domain.DispositionNormal, 0))
		}
	}

	return out
}

func normalizePlatform(v string) string {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(v), `"`))
	switch s {
	case "windows":
		return "windows"
	case "macos", "mac os x", "mac os":
		return "macos"
	case "android":
		return "android"
	case "ios":
		return "ios"
	case "linux":
		return "linux"
	case "chrome os", "chromeos", "chromium os":
		return "chromeos"
	case "":
		return ""
	default:
		return "other"
	}
}

func platformMatches(uaOS, hint string) bool {
	switch uaOS {
	case "windows", "macos", "android", "ios", "chromeos":
		return uaOS == hint
	case "linux":
		// Linux is loosely compatible with Linux and Chrome OS hints.
		return hint == "linux" || hint == "chromeos"
	default:
		return true // unknown UA OS: cannot call it a mismatch
	}
}
