// Package maze generates deterministic, stateless decoy pages with a coherent
// same-origin link graph. Nothing is persisted or shared between requests; the
// page layout is derived from the request fields with HMAC-SHA3-512 via pq.
package maze

import (
	"bytes"
	"encoding/binary"
	"errors"
	"html"
	"net"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/vaproh/verity/internal/pq"
)

const (
	// DefaultMaxBytes bounds generated pages unless Request.MaxBytes overrides it.
	DefaultMaxBytes = 64 << 10
	contentType     = "text/html; charset=utf-8"
	defaultParam    = "vx"
	poisonPrefix    = "/.__vx/"
	maxPoisonIDs    = 64
	maxLinks        = 9
	maxParagraphs   = 6
)

// Request describes one decoy page to generate.
type Request struct {
	Seed        []byte
	Variant     string
	Host        string
	Scheme      string
	Path        string
	Query       string // raw query string without the leading '?'
	MaxBytes    int
	PoisonIDs   []string
	PoisonParam string // query parameter name for poison links, default "vx"
}

// Page is the generated decoy page.
type Page struct {
	ContentType string
	Body        []byte
	Links       []string
	PoisonIDs   []string
}

// Generate returns a deterministic decoy page for req. It has no shared
// mutable state and never exceeds the configured MaxBytes.
func Generate(req Request) (Page, error) {
	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	if scheme == "" {
		scheme = "http"
	}
	if scheme != "http" && scheme != "https" {
		return Page{}, errors.New("maze: scheme must be http or https")
	}
	host := strings.TrimSpace(req.Host)
	if !validHost(host) {
		return Page{}, errors.New("maze: invalid host")
	}
	limit := req.MaxBytes
	if limit <= 0 {
		limit = DefaultMaxBytes
	}
	basePath := cleanPath(req.Path)
	baseDir := path.Dir(basePath)
	if baseDir == "/." || baseDir == "." || baseDir == "" {
		baseDir = "/"
	}
	param := strings.TrimSpace(req.PoisonParam)
	if param == "" {
		param = defaultParam
	}

	st := newStream(req)
	poisonIDs := dedupeIDs(req.PoisonIDs)
	links := make([]string, 0, maxLinks+maxPoisonIDs*2)
	w := &budget{limit: limit}

	title := st.phrase(2, 4) + " " + st.pick(titleSuffixes)
	writeHead(w, title)

	// Navigational link graph. Every link is absolute and same-origin.
	linkCount := 4 + st.intn(maxLinks-3)
	w.add(`<nav>`)
	for i := 0; i < linkCount && !w.full; i++ {
		p := baseDir + "/" + slug(st)
		if baseDir == "/" {
			p = "/" + slug(st)
		}
		link := buildURL(scheme, host, p, "ref="+st.token(5))
		anchor := html.EscapeString(st.phrase(1, 2))
		if !w.add(`<a href="` + html.EscapeString(link) + `">` + anchor + `</a> `) {
			break
		}
		links = append(links, link)
	}
	w.add(`</nav>`)

	// Poison links are hidden, same-origin decoys. Both the path form and the
	// query-parameter form are emitted so either detector can catch them.
	injected := make([]string, 0, len(poisonIDs))
	if !w.full {
		w.add(`<div class="vx" hidden aria-hidden="true">`)
		for _, id := range poisonIDs {
			if len(injected) >= maxPoisonIDs {
				break
			}
			pathLink := buildURL(scheme, host, poisonPrefix+id, "")
			queryLink := buildURL(scheme, host, basePath, poisonQuery(param, id))
			addedPath := w.add(`<a href="` + html.EscapeString(pathLink) + `" tabindex="-1">.</a>`)
			if addedPath {
				links = append(links, pathLink)
			}
			addedQuery := w.add(`<a href="` + html.EscapeString(queryLink) + `" tabindex="-1">.</a>`)
			if addedQuery {
				links = append(links, queryLink)
			}
			if addedPath || addedQuery {
				injected = append(injected, id)
			}
			if w.full {
				break
			}
		}
		w.add(`</div>`)
	}

	paragraphs := 2 + st.intn(maxParagraphs-1)
	for i := 0; i < paragraphs && !w.full; i++ {
		heading := html.EscapeString(st.phrase(1, 3))
		body := html.EscapeString(st.sentence(5, 11)) + ". " + html.EscapeString(st.sentence(4, 9)) + "."
		if !w.add(`<h2>` + heading + `</h2><p>` + body + `</p>`) {
			break
		}
	}
	if !w.full {
		footer := html.EscapeString(st.phrase(2, 4))
		w.add(`<footer><p>` + footer + `.</p></footer>`)
	}
	w.add(`</main></body></html>`)

	body := w.buf.Bytes()
	if len(body) > limit {
		body = body[:limit]
	}
	return Page{
		ContentType: contentType,
		Body:        body,
		Links:       links,
		PoisonIDs:   injected,
	}, nil
}

func validHost(host string) bool {
	if host == "" || len(host) > 300 {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c == 0x7f || c == '/' || c == '\\' || c == '?' || c == '#' || c == '@' || c == '%' {
			return false
		}
	}
	u, err := url.Parse("http://" + host + "/")
	if err != nil || u.Host != host || u.User != nil || u.Path != "/" {
		return false
	}
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	if strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]") {
		name = strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")
	}
	if name == "" {
		return false
	}
	if ip := net.ParseIP(name); ip != nil {
		return true
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return !strings.HasPrefix(name, ".") && !strings.Contains(name, "..")
}

func cleanPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	p = path.Clean("/" + p)
	if p == "." {
		return "/"
	}
	return p
}

func buildURL(scheme, host, p, rawQuery string) string {
	u := url.URL{Scheme: scheme, Host: host, Path: p, RawQuery: rawQuery}
	return u.String()
}

func poisonQuery(param, id string) string {
	vals := url.Values{}
	vals.Set(param, id)
	return vals.Encode()
}

func dedupeIDs(ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
		if len(out) >= maxPoisonIDs {
			break
		}
	}
	return out
}

// stream is a per-call HMAC-SHA3-512 keystream. It holds no package state.
type stream struct {
	key     []byte
	counter uint64
	buf     []byte
}

func newStream(req Request) *stream {
	derived := pq.Derive(req.Seed, "maze/v1")
	material := strings.Join([]string{
		"maze/v1",
		req.Variant,
		strings.ToLower(strings.TrimSpace(req.Scheme)),
		strings.TrimSpace(req.Host),
		req.Path,
		req.Query,
	}, "\x00")
	return &stream{key: pq.MACBytes(derived, material)}
}

func (s *stream) next64() uint64 {
	if len(s.buf) < 8 {
		s.counter++
		s.buf = pq.MACBytes(s.key, "maze/v1:"+strconv.FormatUint(s.counter, 10))
	}
	v := binary.BigEndian.Uint64(s.buf[:8])
	s.buf = s.buf[8:]
	return v
}

func (s *stream) intn(n int) int {
	if n <= 0 {
		return 0
	}
	return int(s.next64() % uint64(n))
}

func (s *stream) pick(list []string) string {
	if len(list) == 0 {
		return "leaf"
	}
	return list[s.intn(len(list))]
}

func (s *stream) token(n int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var b strings.Builder
	b.Grow(n)
	for i := 0; i < n; i++ {
		b.WriteByte(alphabet[s.intn(len(alphabet))])
	}
	return b.String()
}

func (s *stream) word() string {
	if s.intn(5) == 0 {
		return s.token(3 + s.intn(4))
	}
	return s.pick(vocabulary)
}

func (s *stream) phrase(minWords, maxWords int) string {
	n := minWords
	if maxWords > minWords {
		n += s.intn(maxWords - minWords + 1)
	}
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		parts = append(parts, s.word())
	}
	return strings.Join(parts, " ")
}

// sentence walks the embedded first-order Markov chain before falling back to
// vocabulary words when the chain reaches a terminal state.
func (s *stream) sentence(minWords, maxWords int) string {
	n := minWords
	if maxWords > minWords {
		n += s.intn(maxWords - minWords + 1)
	}
	current := s.pick(markovStarts)
	words := []string{current}
	for len(words) < n {
		nexts := markovTransitions[current]
		if len(nexts) == 0 {
			nexts = vocabulary
		}
		current = s.pick(nexts)
		words = append(words, current)
	}
	return strings.Join(words, " ")
}

func slug(s *stream) string {
	return s.pick(vocabulary) + "-" + s.pick(vocabulary) + "-" + s.token(4)
}

type budget struct {
	buf   bytes.Buffer
	limit int
	full  bool
}

func (b *budget) add(s string) bool {
	if b.full {
		return false
	}
	if b.buf.Len()+len(s) > b.limit {
		b.full = true
		return false
	}
	b.buf.WriteString(s)
	return true
}

func writeHead(w *budget, title string) {
	w.add(`<!doctype html><html lang="en"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width, initial-scale=1">` +
		`<title>` + html.EscapeString(title) + `</title><style>` +
		`body{margin:0;padding:2rem;font-family:Georgia,serif;line-height:1.5;color:#222;background:#faf8f2}` +
		`main{max-width:46rem;margin:0 auto}` +
		`nav a{margin-right:1rem;color:#1d4f91}` +
		`.vx{position:absolute;left:-9999px;top:-9999px;width:1px;height:1px;overflow:hidden}` +
		`</style></head><body><main><h1>` + html.EscapeString(title) + `</h1>`)
}

var vocabulary = []string{
	"archive", "atlas", "beacon", "bridge", "calm", "canopy", "cedar", "cipher",
	"compass", "corridor", "crystal", "dawn", "delta", "drift", "ember", "field",
	"forest", "fountain", "garden", "glass", "harbor", "harvest", "haven", "hollow",
	"horizon", "index", "island", "lantern", "ledger", "library", "linden", "marsh",
	"meadow", "mirror", "monument", "moss", "north", "orchard", "panel", "pebble",
	"pine", "plaza", "prism", "quiet", "quarry", "ridge", "river", "sanctuary",
	"signal", "silver", "sky", "sparrow", "spring", "stone", "studio", "summit",
	"terrace", "timber", "trail", "valley", "vault", "velvet", "village", "willow",
}

var titleSuffixes = []string{
	"notes", "archive", "journal", "reference", "collection", "gazette",
	"review", "digest", "index", "almanac", "bulletin", "compendium",
}

var markovStarts = []string{
	"quiet", "north", "silver", "ancient", "hidden", "open", "luminous", "steady",
}

// markovTransitions is a small read-only first-order Markov chain over the
// embedded vocabulary.
var markovTransitions = map[string][]string{
	"quiet":    {"harbor", "garden", "ledger", "signal"},
	"north":    {"ridge", "trail", "beacon", "orchard"},
	"silver":   {"river", "mirror", "lantern", "bridge"},
	"ancient":  {"cedar", "vault", "monument", "plaza"},
	"hidden":   {"hollow", "corridor", "spring", "quarry"},
	"open":     {"field", "terrace", "studio", "atlas"},
	"luminous": {"crystal", "prism", "horizon", "canopy"},
	"steady":   {"compass", "timber", "stone", "drift"},
	"harbor":   {"notes", "journal", "lantern", "calm"},
	"garden":   {"moss", "spring", "willow", "haven"},
	"ledger":   {"index", "archive", "cipher", "panel"},
	"signal":   {"beacon", "ridge", "delta", "review"},
	"ridge":    {"trail", "summit", "pine", "horizon"},
	"trail":    {"valley", "beacon", "forest", "drift"},
	"beacon":   {"signal", "north", "trail", "review"},
	"orchard":  {"harvest", "linden", "ridge", "notes"},
	"river":    {"bridge", "drift", "marsh", "valley"},
	"mirror":   {"glass", "silver", "ledger", "cipher"},
	"lantern":  {"corridor", "haven", "path", "signal"},
	"bridge":   {"stone", "timber", "river", "trail"},
	"cedar":    {"grove", "trail", "timber", "ridge"},
	"vault":    {"archive", "ledger", "cipher", "panel"},
	"monument": {"plaza", "stone", "terrace", "archive"},
	"plaza":    {"fountain", "studio", "terrace", "stone"},
	"hollow":   {"marsh", "pine", "valley", "sanctuary"},
	"corridor": {"glass", "panel", "crystal", "lantern"},
	"spring":   {"river", "meadow", "willow", "moss"},
	"quarry":   {"stone", "ridge", "drift", "summit"},
	"field":    {"meadow", "harvest", "horizon", "signal"},
	"terrace":  {"garden", "stone", "city", "study"},
	"studio":   {"panel", "glass", "ledger", "notes"},
	"atlas":    {"index", "volume", "plate", "compendium"},
	"crystal":  {"prism", "dawn", "glass", "vault"},
	"prism":    {"dawn", "crystal", "glass", "horizon"},
	"horizon":  {"field", "signal", "drift", "silver"},
	"canopy":   {"forest", "linden", "garden", "shade"},
	"compass":  {"north", "beacon", "ridge", "silver"},
	"timber":   {"bridge", "pine", "cedar", "frame"},
	"stone":    {"bridge", "trail", "plaza", "valley"},
	"drift":    {"marsh", "river", "field", "horizon"},
}
