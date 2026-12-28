// Package api wires Verity's HTTP surface: public endpoints, admin endpoints,
// embedded widget/dashboard assets and shared middleware.
package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"path"
	"strings"

	"github.com/vaproh/verity/internal/api/admin"
	"github.com/vaproh/verity/internal/api/middleware"
	"github.com/vaproh/verity/internal/api/public"
	"github.com/vaproh/verity/internal/assets"
	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/engine"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/web"
)

// Options are the dependencies required to build the HTTP server.
type Options struct {
	Cfg     *config.Config
	Store   storage.Store
	Engine  *engine.Engine
	Assets  *assets.Service
	Logger  *slog.Logger
	Version string
}

// Server owns the wired HTTP handler.
type Server struct {
	handler http.Handler
	Admin   *admin.Handler
	Public  *public.Handler
}

const dashboardCSP = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; " +
	"frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"

// New builds the complete HTTP handler.
func New(ctx context.Context, opts Options) (*Server, error) {
	if opts.Cfg == nil || opts.Store == nil || opts.Engine == nil || opts.Assets == nil {
		return nil, errors.New("api: config, store, engine and assets are required")
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	ip := middleware.NewClientIP(opts.Cfg.Prefixes())

	widgetFS := web.WidgetFS()
	widgetJS, err := fs.ReadFile(widgetFS, "widget.js")
	if err != nil {
		return nil, fmt.Errorf("api: read embedded widget.js: %w", err)
	}
	widgetCSS, err := fs.ReadFile(widgetFS, "widget.css")
	if err != nil {
		return nil, fmt.Errorf("api: read embedded widget.css: %w", err)
	}
	widgetPQ, err := fs.ReadFile(widgetFS, "widget-pq.wasm")
	if err != nil {
		return nil, fmt.Errorf("api: read embedded widget-pq.wasm: %w", err)
	}
	pub := &public.Handler{
		Cfg: opts.Cfg, Store: opts.Store, Engine: opts.Engine, Assets: opts.Assets,
		IP: ip, Log: logger,
		WidgetJSBytes: widgetJS, WidgetJSGzipBytes: gzipBytes(widgetJS), WidgetJSEtag: strongETag(widgetJS),
		WidgetCSSBytes: widgetCSS, WidgetCSSGzipBytes: gzipBytes(widgetCSS), WidgetCSSEtag: strongETag(widgetCSS),
		WidgetPQBytes: widgetPQ, WidgetPQGzipBytes: gzipBytes(widgetPQ), WidgetPQEtag: strongETag(widgetPQ),
	}
	adm, err := admin.NewHandler(ctx, opts.Cfg, opts.Store, opts.Assets, opts.Engine, ip, opts.Version, logger)
	if err != nil {
		return nil, err
	}
	static, err := newStatic(web.DashboardFS(), dashboardCSP, opts.Cfg)
	if err != nil {
		return nil, fmt.Errorf("api: load dashboard assets: %w", err)
	}

	mux := http.NewServeMux()
	// Public API: root paths stay for compatibility and the same surface is
	// mirrored under the opaque per-install prefix /v/<alias>.
	registerPublic(mux, pub, "")
	aliasPrefix := "/v/" + opts.Engine.InstallAlias()
	registerPublic(mux, pub, aliasPrefix)
	// Admin API.
	adm.Register(mux)

	// Dashboard + landing.
	mux.HandleFunc("GET /admin", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusFound)
	})
	mux.HandleFunc("GET /admin/", static.serveAdmin)
	mux.HandleFunc("GET /favicon.svg", static.serveFavicon)
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/", http.StatusFound)
	})

	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ip.Scheme(r) == "https" {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if r.Method == http.MethodOptions && isPublicPreflight(r.URL.Path, aliasPrefix) {
			pub.Preflight(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
	var h http.Handler = root
	if strings.TrimSpace(opts.Cfg.Admin.Host) != "" {
		h = middleware.RestrictAdminHost(opts.Cfg.Admin.Host)(h)
	}
	h = middleware.SecurityHeaders(h)
	h = middleware.RequestLogger(logger)(h)
	h = middleware.Recover(logger)(h)
	return &Server{handler: h, Admin: adm, Public: pub}, nil
}

func registerPublic(mux *http.ServeMux, pub *public.Handler, prefix string) {
	mux.HandleFunc("GET "+prefix+"/health", pub.Health)
	mux.HandleFunc("GET "+prefix+"/health/live", pub.HealthLive)
	mux.HandleFunc("GET "+prefix+"/health/ready", pub.HealthReady)
	mux.HandleFunc("GET "+prefix+"/api/v1/health", pub.Health)
	mux.HandleFunc("GET "+prefix+"/.well-known/security.txt", pub.SecurityTxt)
	mux.HandleFunc("GET "+prefix+"/api/v1/arena/stats", pub.ArenaStats)
	mux.HandleFunc("GET "+prefix+"/api/v1/edge/keys", pub.EdgeKeys)
	mux.HandleFunc("GET "+prefix+"/api/v1/sites/{key}/config", pub.SiteConfig)
	mux.HandleFunc("GET "+prefix+"/share/{token}", pub.Share)
	mux.HandleFunc("POST "+prefix+"/api/v1/form/{key}", pub.FormSubmit)
	mux.HandleFunc("POST "+prefix+"/api/v1/challenges", pub.CreateChallenge)
	mux.HandleFunc("POST "+prefix+"/api/v1/challenges/{id}/verify", pub.VerifyChallenge)
	mux.HandleFunc("POST "+prefix+"/api/v1/siteverify", pub.SiteVerify)
	mux.HandleFunc("POST "+prefix+"/api/v1/gate/device-check", pub.GateDeviceCheck)
	mux.HandleFunc("GET "+prefix+"/api/v1/assets/{id}/image", pub.AssetImage)
	mux.HandleFunc("GET "+prefix+"/c/{token}", pub.Canary)
	mux.HandleFunc("GET "+prefix+"/widget.js", pub.WidgetJS)
	mux.HandleFunc("GET "+prefix+"/api/v1/widget.js", pub.WidgetJS)
	mux.HandleFunc("GET "+prefix+"/widget.css", pub.WidgetCSS)
	mux.HandleFunc("GET "+prefix+"/api/v1/widget.css", pub.WidgetCSS)
	mux.HandleFunc("GET "+prefix+"/widget-pq.wasm", pub.WidgetPQ)
	mux.HandleFunc("GET "+prefix+"/api/v1/widget-pq.wasm", pub.WidgetPQ)
	mux.HandleFunc(prefix+"/api/v1/", pub.NotFound)
}

// isPublicPreflight reports whether path belongs to a public CORS-preflighted
// API route (root or alias). Admin and siteverify are excluded.
func isPublicPreflight(path, aliasPrefix string) bool {
	rest, ok := strings.CutPrefix(path, "/api/v1/")
	if !ok {
		if aliasPrefix == "" {
			return false
		}
		rest, ok = strings.CutPrefix(path, aliasPrefix+"/api/v1/")
		if !ok {
			return false
		}
	}
	if rest == "siteverify" || rest == "gate/device-check" || rest == "admin" || strings.HasPrefix(rest, "admin/") {
		return false
	}
	return true
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler { return s.handler }

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil
	}
	if _, err := zw.Write(b); err != nil {
		return nil
	}
	if err := zw.Close(); err != nil {
		return nil
	}
	return buf.Bytes()
}

func strongETag(b []byte) string {
	sum := pq.HashBytes(b)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

// static serves the embedded dashboard bundle from memory.
type static struct {
	files map[string][]byte
	etags map[string]string
	csp   string
	dev   bool
}

func newStatic(fsys fs.FS, csp string, cfg *config.Config) (*static, error) {
	s := &static{files: map[string][]byte{}, etags: map[string]string{}, csp: csp, dev: cfg.Env == "development"}
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, rerr := fs.ReadFile(fsys, p)
		if rerr != nil {
			return rerr
		}
		if len(s.files) > 500 {
			return errors.New("too many dashboard files")
		}
		s.files[p] = data
		s.etags[p] = strongETag(data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	index, ok := s.files["index.html"]
	if !ok {
		return nil, errors.New("dashboard bundle has no index.html")
	}
	// Version the fixed-name JS/CSS references in index.html with their content
	// hashes so a deploy never mixes old cached assets with a new console.
	html := string(index)
	for _, asset := range []string{"app.js", "app.css"} {
		etag, ok := s.etags[asset]
		if !ok {
			continue
		}
		v := strings.Trim(etag, `"`)
		for _, q := range []string{`"`, `'`} {
			html = strings.ReplaceAll(html, "./"+asset+q, "./"+asset+"?v="+v+q)
		}
	}
	if html != string(index) {
		s.files["index.html"] = []byte(html)
		s.etags["index.html"] = strongETag(s.files["index.html"])
	}
	return s, nil
}

func (s *static) serveAdmin(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/admin/")
	if rel == "" {
		rel = "index.html"
	}
	if strings.Contains(rel, "..") || strings.Contains(rel, "\\") || strings.HasPrefix(rel, "/") {
		http.NotFound(w, r)
		return
	}
	name := path.Clean(rel)
	data, ok := s.files[name]
	if !ok {
		// SPA fallback: extension-less paths resolve to index.html. Missing
		// files with an extension stay 404 so broken bundles are visible.
		if path.Ext(name) == "" {
			data, ok = s.files["index.html"]
			name = "index.html"
		}
	}
	if !ok {
		middleware.WriteError(w, http.StatusNotFound, "not_found", "file not found")
		return
	}
	isIndex := name == "index.html"
	hdr := w.Header()
	hdr.Set("Content-Type", middleware.ContentTypeByExt(name))
	hdr.Set("ETag", s.etags[name])
	if isIndex {
		hdr.Set("Cache-Control", "no-cache")
		hdr.Set("Content-Security-Policy", s.csp)
	} else {
		// Non-index assets are requested through content-versioned URLs in the
		// console HTML, so they can be cached aggressively and safely.
		hdr.Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	if r.Header.Get("If-None-Match") == s.etags[name] {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (s *static) serveFavicon(w http.ResponseWriter, r *http.Request) {
	data, ok := s.files["favicon.svg"]
	if !ok {
		data, ok = s.files["favicon.png"]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/png")
	} else {
		w.Header().Set("Content-Type", "image/svg+xml")
	}
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}
