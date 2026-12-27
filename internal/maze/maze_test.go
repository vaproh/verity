package maze

import (
	"bytes"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func baseRequest() Request {
	return Request{
		Seed:        []byte("0123456789abcdef0123456789abcdef"),
		Variant:     "wall",
		Host:        "app.example.com",
		Scheme:      "https",
		Path:        "/blog/post",
		Query:       "tab=1&ref=abc",
		PoisonIDs:   []string{"poison-one", "poison-two"},
		PoisonParam: "vx",
	}
}

func TestGenerateDeterministic(t *testing.T) {
	req := baseRequest()
	a, err := Generate(req)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate(req)
	if err != nil {
		t.Fatal(err)
	}
	if a.ContentType != "text/html; charset=utf-8" {
		t.Errorf("ContentType = %q", a.ContentType)
	}
	if !bytes.Equal(a.Body, b.Body) {
		t.Error("same request produced different bodies")
	}
	if strings.Join(a.Links, "|") != strings.Join(b.Links, "|") {
		t.Error("same request produced different links")
	}
	if strings.Join(a.PoisonIDs, "|") != strings.Join(b.PoisonIDs, "|") {
		t.Errorf("poison IDs differ: %v vs %v", a.PoisonIDs, b.PoisonIDs)
	}
}

func TestGenerateBoundedSize(t *testing.T) {
	for _, max := range []int{0, 2048, 4096, 8192} {
		req := baseRequest()
		req.MaxBytes = max
		p, err := Generate(req)
		if err != nil {
			t.Fatalf("max=%d: %v", max, err)
		}
		limit := max
		if limit == 0 {
			limit = DefaultMaxBytes
		}
		if len(p.Body) > limit {
			t.Errorf("max=%d: body len %d exceeds limit", max, len(p.Body))
		}
		if len(p.Body) == 0 {
			t.Errorf("max=%d: empty body", max)
		}
	}
	// Tiny budgets must still be honored.
	req := baseRequest()
	req.MaxBytes = 64
	p, err := Generate(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Body) > 64 {
		t.Errorf("tiny body len = %d", len(p.Body))
	}
}

var hrefRE = regexp.MustCompile(`<a[^>]+href="([^"]+)"`)

func TestGenerateSameOriginLinks(t *testing.T) {
	req := baseRequest()
	p, err := Generate(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Links) < 5 {
		t.Fatalf("too few links: %d", len(p.Links))
	}
	hrefs := hrefRE.FindAllStringSubmatch(string(p.Body), -1)
	if len(hrefs) == 0 {
		t.Fatal("body has no anchors")
	}
	prefix := req.Scheme + "://" + req.Host + "/"
	check := func(link string) {
		t.Helper()
		if !strings.HasPrefix(link, prefix) {
			t.Errorf("link %q is not absolute same-origin (%s)", link, prefix)
			return
		}
		u, err := url.Parse(link)
		if err != nil {
			t.Errorf("parse link %q: %v", link, err)
			return
		}
		if u.Scheme != req.Scheme || u.Host != req.Host || u.User != nil {
			t.Errorf("link %q escaped origin: %s %s", link, u.Scheme, u.Host)
		}
	}
	for _, link := range p.Links {
		check(link)
	}
	for _, h := range hrefs {
		check(html.UnescapeString(h[1]))
	}
	bodyLower := strings.ToLower(string(p.Body))
	if strings.Contains(bodyLower, "<script") || strings.Contains(bodyLower, "//evil") {
		t.Error("maze page contains scripts or external references")
	}
	// Every raw http(s) occurrence in the page must belong to a same-origin href.
	for _, m := range regexp.MustCompile(`https?://[^\s"'<>]+`).FindAllString(string(p.Body), -1) {
		check(html.UnescapeString(m))
	}
	// Links stay under the original section directory.
	for _, link := range p.Links {
		u, _ := url.Parse(link)
		if strings.HasPrefix(u.Path, poisonPrefix) {
			continue
		}
		if u.Path != req.Path && !strings.HasPrefix(u.Path, "/blog/") {
			t.Errorf("maze link path %q escaped base directory", u.Path)
		}
	}
}

func TestGeneratePoisonIDs(t *testing.T) {
	req := baseRequest()
	req.PoisonIDs = []string{"alpha123", "beta456"}
	req.PoisonParam = "trap"
	p, err := Generate(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.PoisonIDs) != 2 || p.PoisonIDs[0] != "alpha123" || p.PoisonIDs[1] != "beta456" {
		t.Fatalf("PoisonIDs = %v", p.PoisonIDs)
	}
	body := string(p.Body)
	for _, id := range req.PoisonIDs {
		if !strings.Contains(body, id) {
			t.Errorf("body missing poison id %q", id)
		}
	}
	if !strings.Contains(body, "/.__vx/alpha123") {
		t.Error("body missing path poison link")
	}
	if !strings.Contains(body, "trap=beta456") {
		t.Error("body missing query poison link")
	}
	links := strings.Join(p.Links, "\n")
	for _, want := range []string{"/.__vx/alpha123", "trap=beta456"} {
		if !strings.Contains(links, want) {
			t.Errorf("Links missing %q", want)
		}
	}
}

func TestGenerateVariesAcrossInputs(t *testing.T) {
	base, err := Generate(baseRequest())
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		modify func(*Request)
	}{
		{"seed", func(r *Request) { r.Seed = []byte("a-different-seed-value-0123456789") }},
		{"path", func(r *Request) { r.Path = "/docs/guide" }},
		{"query", func(r *Request) { r.Query = "tab=2" }},
		{"variant", func(r *Request) { r.Variant = "maze" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := baseRequest()
			tc.modify(&req)
			other, err := Generate(req)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(base.Body, other.Body) {
				t.Errorf("%s change did not alter body", tc.name)
			}
		})
	}
}

func TestGenerateRejectsBadOrigin(t *testing.T) {
	cases := []struct {
		name   string
		modify func(*Request)
	}{
		{"scheme", func(r *Request) { r.Scheme = "ftp" }},
		{"empty host", func(r *Request) { r.Host = "" }},
		{"host path", func(r *Request) { r.Host = "evil.example/path" }},
		{"host userinfo", func(r *Request) { r.Host = "user@evil.example" }},
		{"host space", func(r *Request) { r.Host = "evil example.com" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := baseRequest()
			tc.modify(&req)
			if _, err := Generate(req); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestGenerateIPv6HostAndRootPath(t *testing.T) {
	req := baseRequest()
	req.Host = "[2001:db8::1]:8443"
	req.Scheme = "http"
	req.Path = "/"
	p, err := Generate(req)
	if err != nil {
		t.Fatalf("ipv6 host: %v", err)
	}
	for _, link := range p.Links {
		if !strings.HasPrefix(link, "http://[2001:db8::1]:8443/") {
			t.Fatalf("unexpected link for ipv6 host: %q", link)
		}
	}
}

func FuzzGenerate(f *testing.F) {
	base := baseRequest()
	f.Add(string(base.Seed), base.Variant, base.Host, base.Scheme, base.Path, base.Query, base.MaxBytes, "one", base.PoisonParam)
	f.Add("", "", "app.example.com", "", "/", "", 0, "", "")
	f.Add("s", "v", "user@bad", "ftp", "//evil", "a=b", -5, "id", "p")
	f.Add("s", "v", "[::1]:80", "https", "/a/b", "", 64, "\x00\xff", "vx")
	f.Fuzz(func(t *testing.T, seed, variant, host, scheme, path, query string, maxBytes int, poisonID, poisonParam string) {
		req := Request{
			Seed:        []byte(seed),
			Variant:     variant,
			Host:        host,
			Scheme:      scheme,
			Path:        path,
			Query:       query,
			MaxBytes:    maxBytes,
			PoisonIDs:   []string{poisonID, poisonID},
			PoisonParam: poisonParam,
		}
		p, err := Generate(req)
		if err != nil {
			return
		}
		limit := maxBytes
		if limit <= 0 {
			limit = DefaultMaxBytes
		}
		if len(p.Body) > limit {
			t.Fatalf("body len %d exceeds maxBytes %d", len(p.Body), limit)
		}
		if p.ContentType != "text/html; charset=utf-8" {
			t.Fatalf("content type = %q", p.ContentType)
		}
		if len(p.Links) > 0 {
			u, err := url.Parse(p.Links[0])
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
				t.Fatalf("bad generated link %q: %v", p.Links[0], err)
			}
		}
	})
}
