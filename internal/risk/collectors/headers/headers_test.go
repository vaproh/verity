package headers_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/risk/collectors/headers"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
const firefoxUA = "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"

func byName(signals []domain.Signal) map[string]domain.Signal {
	m := make(map[string]domain.Signal, len(signals))
	for _, s := range signals {
		m[s.Name] = s
	}
	return m
}

func chromeHeaders() http.Header {
	h := make(http.Header)
	h.Set("Accept", "application/json")
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	h.Set("Sec-Fetch-Site", "cross-site")
	h.Set("Sec-Fetch-Mode", "cors")
	h.Set("Sec-Fetch-Dest", "empty")
	h.Set("Sec-CH-UA", `"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"`)
	h.Set("Sec-CH-UA-Platform", `"Windows"`)
	h.Set("Sec-CH-UA-Mobile", "?0")
	return h
}

func collect(ua string, h http.Header, scheme string) map[string]domain.Signal {
	return byName(headers.Collect(&domain.RiskInput{Request: domain.RequestMeta{UserAgent: ua, Header: h, Scheme: scheme}}))
}

func TestCollectMalformedInputs(t *testing.T) {
	inputs := []*domain.RiskInput{
		nil,
		{},
		{Request: domain.RequestMeta{UserAgent: "asdfghjkl", Header: http.Header{}}},
		{Request: domain.RequestMeta{UserAgent: strings.Repeat("A", 100000), Header: http.Header{"Accept": {strings.Repeat("*/*,", 10000)}}}},
		{Request: domain.RequestMeta{UserAgent: chromeUA, Header: http.Header{"Accept-Language": {"\x00;;;,,,q=x"}}, Scheme: "https"}},
	}
	for i, in := range inputs {
		signals := headers.Collect(in)
		if len(signals) != 6 {
			t.Fatalf("input %d: got %d signals, want 6", i, len(signals))
		}
		for _, s := range signals {
			if s.Category != domain.CategoryHeaders || s.Confidence < 0 || s.Confidence > 1 {
				t.Fatalf("input %d: invalid signal %+v", i, s)
			}
			if !s.Available && (s.Points != 0 || s.Disposition != domain.DispositionUnknown) {
				t.Fatalf("input %d: unavailable signal not neutral: %+v", i, s)
			}
		}
	}
}

func TestRealChromeHeadersNormal(t *testing.T) {
	m := collect(chromeUA, chromeHeaders(), "https")
	for name, s := range m {
		if !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
			t.Fatalf("chrome header signal %s = %+v, want available normal 0", name, s)
		}
	}
	if s := m["headers.sec_fetch"]; s.Value != "cross-site/cors/empty" {
		t.Fatalf("sec_fetch value = %v", s.Value)
	}
}

func TestChromeMissingBrowserHeaders(t *testing.T) {
	m := collect(chromeUA, http.Header{}, "https")
	want := map[string]struct {
		points int
		conf   float64
	}{
		"headers.accept":          {6, 0.7},
		"headers.accept_language": {8, 0.8},
		"headers.accept_encoding": {6, 0.7},
		"headers.sec_fetch":       {12, 0.75},
		"headers.sec_ch_ua":       {6, 0.6},
	}
	for name, w := range want {
		s := m[name]
		if !s.Available || s.Points != w.points || s.Confidence != w.conf || s.Disposition != domain.DispositionSuspicious {
			t.Fatalf("%s = %+v, want suspicious %d @ %.2f", name, s, w.points, w.conf)
		}
	}
	if s := m["headers.consistency"]; !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("consistency = %+v", s)
	}
}

func TestAcceptAndAcceptLanguage(t *testing.T) {
	h := chromeHeaders()
	h.Set("Accept", "*/*")
	m := collect(chromeUA, h, "https")
	if s := m["headers.accept"]; !s.Available || s.Points != 5 || s.Confidence != 0.6 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("*/* accept = %+v", s)
	}

	h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9")
	h.Set("Accept-Language", ";;;")
	m = collect(chromeUA, h, "https")
	if s := m["headers.accept"]; s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("normal accept = %+v", s)
	}
	if s := m["headers.accept_language"]; !s.Available || s.Points != 6 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("malformed accept-language = %+v", s)
	}

	for _, good := range []string{"en-US,en;q=0.9", "en", "*", "de-DE,de;q=0.8,en;q=0.5", "fr-CA"} {
		h.Set("Accept-Language", good)
		m = collect(chromeUA, h, "https")
		if s := m["headers.accept_language"]; s.Points != 0 || s.Disposition != domain.DispositionNormal {
			t.Fatalf("%q accept-language = %+v, want normal", good, s)
		}
	}
	for _, bad := range []string{"en;q=2", "en;q=abc", "en;foo=bar", ",en", "en,,fr", "en;q="} {
		h.Set("Accept-Language", bad)
		m = collect(chromeUA, h, "https")
		if s := m["headers.accept_language"]; s.Disposition != domain.DispositionSuspicious || s.Points != 6 {
			t.Fatalf("%q accept-language = %+v, want suspicious 6", bad, s)
		}
	}
}

func TestSecFetch(t *testing.T) {
	badHeaders := []struct {
		name string
		site string
		mode string
		dest string
	}{
		{"navigate-empty", "same-origin", "navigate", "empty"},
		{"cors-document", "same-origin", "cors", "document"},
		{"invalid-site", "evil", "cors", "empty"},
		{"invalid-mode", "same-origin", "teleport", "empty"},
		{"incomplete", "same-origin", "cors", ""},
	}
	for _, tc := range badHeaders {
		h := chromeHeaders()
		h.Set("Sec-Fetch-Site", tc.site)
		h.Set("Sec-Fetch-Mode", tc.mode)
		h.Set("Sec-Fetch-Dest", tc.dest)
		m := collect(chromeUA, h, "https")
		if s := m["headers.sec_fetch"]; !s.Available || s.Points != 12 || s.Confidence != 0.8 || s.Disposition != domain.DispositionSuspicious {
			t.Fatalf("%s sec_fetch = %+v, want suspicious 12 @ 0.8", tc.name, s)
		}
	}

	h := chromeHeaders()
	h.Del("Sec-Fetch-Site")
	h.Del("Sec-Fetch-Mode")
	h.Del("Sec-Fetch-Dest")
	m := collect(firefoxUA, h, "https")
	if s := m["headers.sec_fetch"]; s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
		t.Fatalf("firefox missing sec_fetch = %+v, want unavailable", s)
	}
	h.Set("Sec-Fetch-Site", "same-origin")
	h.Set("Sec-Fetch-Mode", "navigate")
	h.Set("Sec-Fetch-Dest", "document")
	m = collect(firefoxUA, h, "https")
	if s := m["headers.sec_fetch"]; !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("firefox valid sec_fetch = %+v, want normal", s)
	}
}

func TestSecCHUA(t *testing.T) {
	// On http the signal is unavailable.
	h := chromeHeaders()
	m := collect(chromeUA, h, "http")
	if s := m["headers.sec_ch_ua"]; s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
		t.Fatalf("http sec_ch_ua = %+v, want unavailable", s)
	}
	// Non-Chromium UA is unavailable.
	m = collect(firefoxUA, http.Header{}, "https")
	if s := m["headers.sec_ch_ua"]; s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
		t.Fatalf("firefox sec_ch_ua = %+v, want unavailable", s)
	}
	// Platform without Sec-CH-UA.
	h = chromeHeaders()
	h.Del("Sec-CH-UA")
	m = collect(chromeUA, h, "https")
	if s := m["headers.sec_ch_ua"]; !s.Available || s.Points != 8 || s.Disposition != domain.DispositionSuspicious || s.Value != "platform-without-sec-ch-ua" {
		t.Fatalf("platform without sec-ch-ua = %+v", s)
	}
	// Brand list missing Chromium.
	h = chromeHeaders()
	h.Set("Sec-CH-UA", `"Google Chrome";v="131"`)
	m = collect(chromeUA, h, "https")
	if s := m["headers.sec_ch_ua"]; !s.Available || s.Points != 15 || s.Confidence != 0.8 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("missing chromium brand = %+v", s)
	}
	// Chromium present is normal.
	h = chromeHeaders()
	h.Set("Sec-CH-UA", `"Chromium";v="131"`)
	m = collect(chromeUA, h, "https")
	if s := m["headers.sec_ch_ua"]; !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("chromium brand = %+v", s)
	}
}

func TestToolHeadersAndConsistency(t *testing.T) {
	h := http.Header{}
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Sec-Fetch-Site", "none")
	h.Set("Sec-Fetch-Mode", "cors")
	h.Set("Sec-Fetch-Dest", "empty")
	h.Set("Sec-CH-UA", `"Chromium";v="131"`)
	m := collect("curl/8.4.0", h, "https")
	if s := m["headers.consistency"]; !s.Available || s.Points != 10 || s.Confidence != 0.7 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("tool consistency = %+v", s)
	}
	for _, name := range []string{"headers.accept", "headers.accept_language", "headers.accept_encoding", "headers.sec_fetch", "headers.sec_ch_ua"} {
		if s := m[name]; s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
			t.Fatalf("tool %s = %+v, want unavailable", name, s)
		}
	}

	// A tool with one extra header is not browser-rich.
	h2 := http.Header{}
	h2.Set("Accept-Language", "en-US")
	h2.Set("Sec-Fetch-Site", "none")
	m = collect("curl/8.4.0", h2, "https")
	if s := m["headers.consistency"]; s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
		t.Fatalf("tool with few headers consistency = %+v", s)
	}
}
