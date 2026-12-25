// Package headers collects risk signals from HTTP request headers.
package headers

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/vaproh/verity/internal/domain"
	uacol "github.com/vaproh/verity/internal/risk/collectors/useragent"
)

func sig(name string, value any, conf float64, available bool, explanation, disposition string, points int) domain.Signal {
	return domain.Signal{
		Name:        name,
		Category:    domain.CategoryHeaders,
		Value:       value,
		Confidence:  conf,
		Available:   available,
		Explanation: explanation,
		Disposition: disposition,
		Points:      points,
	}
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func unavailable(name, explanation string) domain.Signal {
	return sig(name, "unavailable", 0, false, explanation, domain.DispositionUnknown, 0)
}

// acceptLanguageSane performs a lightweight syntax check of Accept-Language.
func acceptLanguageSane(v string) bool {
	parts := strings.Split(v, ",")
	if len(parts) == 0 || len(parts) > 32 {
		return false
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return false
		}
		tag := part
		if semi := strings.IndexByte(part, ';'); semi >= 0 {
			tag = strings.TrimSpace(part[:semi])
			params := strings.Split(part[semi+1:], ";")
			for _, p := range params {
				p = strings.TrimSpace(p)
				if p == "" {
					return false
				}
				if len(p) < 2 || (p[0] != 'q' && p[0] != 'Q') || p[1] != '=' {
					return false
				}
				q, err := strconv.ParseFloat(strings.TrimSpace(p[2:]), 64)
				if err != nil || q < 0 || q > 1 {
					return false
				}
			}
		}
		if tag == "" || len(tag) > 35 {
			return false
		}
		if tag != "*" && !isLanguageTag(tag) {
			return false
		}
	}
	return true
}

func isLanguageTag(tag string) bool {
	hasAlpha := false
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			hasAlpha = true
		case c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return hasAlpha
}

// Collect returns the HTTP header risk signals for in. It never panics and
// never mutates in.
func Collect(in *domain.RiskInput) []domain.Signal {
	var ua string
	var h http.Header
	var scheme string
	if in != nil {
		ua = in.Request.UserAgent
		h = in.Request.Header
		scheme = in.Request.Scheme
	}
	c := uacol.Classify(ua)
	browser := c.BrowserLike
	chromium := browser && c.Chromium
	isHTTPS := strings.EqualFold(strings.TrimSpace(scheme), "https")

	out := make([]domain.Signal, 0, 6)

	// headers.accept
	if !browser {
		out = append(out, unavailable("headers.accept", "browser Accept header is not expected for a non-browser User-Agent"))
	} else if accept := clip(h.Get("Accept"), 128); accept == "" {
		out = append(out, sig("headers.accept", "missing", 0.7, true, "browser request is missing the Accept header", domain.DispositionSuspicious, 6))
	} else if accept == "*/*" {
		out = append(out, sig("headers.accept", "*/*", 0.6, true, "browser request sent only a wildcard Accept header", domain.DispositionSuspicious, 5))
	} else {
		out = append(out, sig("headers.accept", accept, 0.5, true, "Accept header present", domain.DispositionNormal, 0))
	}

	// headers.accept_language
	if !browser {
		out = append(out, unavailable("headers.accept_language", "browser Accept-Language header is not expected for a non-browser User-Agent"))
	} else if al := strings.TrimSpace(h.Get("Accept-Language")); al == "" {
		out = append(out, sig("headers.accept_language", "missing", 0.8, true, "browser request is missing the Accept-Language header", domain.DispositionSuspicious, 8))
	} else if !acceptLanguageSane(al) {
		out = append(out, sig("headers.accept_language", clip(al, 64), 0.7, true, "Accept-Language header value is malformed", domain.DispositionSuspicious, 6))
	} else {
		out = append(out, sig("headers.accept_language", clip(al, 64), 0.5, true, "Accept-Language header present", domain.DispositionNormal, 0))
	}

	// headers.accept_encoding
	if !browser {
		out = append(out, unavailable("headers.accept_encoding", "browser Accept-Encoding header is not expected for a non-browser User-Agent"))
	} else if ae := strings.TrimSpace(h.Get("Accept-Encoding")); ae == "" {
		out = append(out, sig("headers.accept_encoding", "missing", 0.7, true, "browser request is missing the Accept-Encoding header", domain.DispositionSuspicious, 6))
	} else {
		out = append(out, sig("headers.accept_encoding", clip(ae, 64), 0.5, true, "Accept-Encoding header present", domain.DispositionNormal, 0))
	}

	// headers.sec_fetch
	out = append(out, collectSecFetch(h, browser, chromium))

	// headers.sec_ch_ua
	out = append(out, collectSecCHUA(h, browser, chromium, c.Browser, isHTTPS))

	// headers.consistency
	out = append(out, collectConsistency(h, c))

	return out
}

func collectSecFetch(h http.Header, browser, chromium bool) domain.Signal {
	const name = "headers.sec_fetch"
	if !browser {
		return unavailable(name, "Sec-Fetch headers are not expected for a non-browser User-Agent")
	}
	site := strings.TrimSpace(h.Get("Sec-Fetch-Site"))
	mode := strings.TrimSpace(h.Get("Sec-Fetch-Mode"))
	dest := strings.TrimSpace(h.Get("Sec-Fetch-Dest"))
	anyPresent := site != "" || mode != "" || dest != ""

	if !anyPresent {
		if chromium {
			return sig(name, "missing", 0.75, true, "Chromium browser omitted all Sec-Fetch-* headers", domain.DispositionSuspicious, 12)
		}
		return unavailable(name, "browser omitted Sec-Fetch-* headers; variation is normal for this browser")
	}

	value := site + "/" + mode + "/" + dest
	bad := func(reason string) domain.Signal {
		return sig(name, value, 0.8, true, "inconsistent Sec-Fetch-* headers: "+reason, domain.DispositionSuspicious, 12)
	}
	if site == "" || mode == "" || dest == "" {
		return bad("header set is incomplete")
	}
	switch site {
	case "same-origin", "same-site", "cross-site", "none":
	default:
		return bad("Sec-Fetch-Site value " + clip(site, 32) + " is invalid")
	}
	switch mode {
	case "navigate", "cors", "no-cors", "same-origin", "websocket":
	default:
		return bad("Sec-Fetch-Mode value " + clip(mode, 32) + " is invalid")
	}
	if mode == "navigate" && dest == "empty" {
		return bad("navigate mode cannot have an empty destination")
	}
	if mode == "cors" && dest == "document" {
		return bad("cors mode cannot have document destination")
	}
	return sig(name, value, 0.5, true, "Sec-Fetch-* headers present and consistent", domain.DispositionNormal, 0)
}

func collectSecCHUA(h http.Header, browser, chromium bool, browserName string, isHTTPS bool) domain.Signal {
	const name = "headers.sec_ch_ua"
	if !browser || !chromium || !isHTTPS {
		return unavailable(name, "client hints are only expected from Chromium browsers on https")
	}
	secCH := strings.TrimSpace(h.Get("Sec-CH-UA"))
	platform := strings.TrimSpace(h.Get("Sec-CH-UA-Platform"))

	if secCH == "" {
		if platform != "" {
			return sig(name, "platform-without-sec-ch-ua", 0.8, true, "Sec-CH-UA-Platform present without Sec-CH-UA", domain.DispositionSuspicious, 8)
		}
		return sig(name, "missing", 0.6, true, "Chromium browser on https omitted Sec-CH-UA header", domain.DispositionSuspicious, 6)
	}

	lower := strings.ToLower(secCH)
	hasChromium := strings.Contains(lower, "chromium")
	hasChrome := strings.Contains(lower, "google chrome")
	hasEdge := strings.Contains(lower, "microsoft edge")
	if !hasChromium {
		if (browserName == "chrome" || browserName == "edge") && !hasChrome && !hasEdge {
			return sig(name, clip(secCH, 128), 0.8, true, "User-Agent claims Chrome/Edge but Sec-CH-UA lists neither Chromium nor Chrome/Edge", domain.DispositionSuspicious, 15)
		}
		return sig(name, clip(secCH, 128), 0.8, true, "Sec-CH-UA brand list does not include Chromium", domain.DispositionSuspicious, 15)
	}
	return sig(name, clip(secCH, 128), 0.5, true, "Sec-CH-UA header present and consistent", domain.DispositionNormal, 0)
}

func collectConsistency(h http.Header, c uacol.Client) domain.Signal {
	const name = "headers.consistency"
	if !c.HTTPLibrary && !c.Crawler {
		if c.BrowserLike {
			return sig(name, "browser", 0.5, true, "browser request evaluated by individual header signals", domain.DispositionNormal, 0)
		}
		return unavailable(name, "not a browser or known tool; header consistency not evaluated")
	}
	rich := h.Get("Accept-Language") != ""
	extra := 0
	for _, k := range []string{"Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-CH-UA"} {
		if h.Get(k) != "" {
			extra++
		}
	}
	if rich && extra >= 2 {
		return sig(name, "browser-like headers from non-browser", 0.7, true, "non-browser client sends browser-rich headers (Accept-Language plus Sec-Fetch/Sec-CH-UA)", domain.DispositionSuspicious, 10)
	}
	return unavailable(name, "non-browser client does not send browser-rich headers")
}
