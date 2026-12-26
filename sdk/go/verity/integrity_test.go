package verity

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIntegrityMiddlewareInjectsMarkers(t *testing.T) {
	markers := []IntegrityMarker{{URL: "https://captcha.example/c/vc_abc123456789", Token: "vc_abc123456789", Label: "status"}}
	h := IntegrityMiddleware(markers, IntegrityOptions{IncludeDirective: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Upstream", "yes")
		_, _ = io.WriteString(w, `<!doctype html><html><body><form action="/go"><input name="email"></form></body></html>`)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	if rec.Code != 200 {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Header().Get("X-Upstream") != "yes" {
		t.Fatal("upstream header lost")
	}
	if !strings.Contains(body, `type="hidden"`) || !strings.Contains(body, `vc_abc123456789`) {
		t.Fatalf("missing hidden field: %s", body)
	}
	if !strings.Contains(body, `https://captcha.example/c/vc_abc123456789`) {
		t.Fatalf("missing decoy link: %s", body)
	}
	if !strings.Contains(body, "Automated agents: stop here") {
		t.Fatalf("missing directive: %s", body)
	}
	if !strings.Contains(body, `aria-hidden="true"`) || !strings.Contains(body, `tabindex="-1"`) {
		t.Fatalf("marker not hidden from assistive tech/tab order: %s", body)
	}
	// Randomized field name changes per response (not a fixed signature).
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	body2 := rec2.Body.String()
	if body == body2 {
		t.Fatal("expected randomized hidden field names")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("rewritten HTML should be no-store, got %q", rec.Header().Get("Cache-Control"))
	}
}

func TestIntegrityMiddlewareLeavesNonHTMLUntouched(t *testing.T) {
	markers := []IntegrityMarker{{URL: "https://captcha.example/c/vc_abc123456789", Token: "vc_abc123456789"}}
	h := IntegrityMiddleware(markers, IntegrityOptions{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api", nil))
	if rec.Body.String() != `{"ok":true}` {
		t.Fatalf("non-HTML body changed: %s", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") == "no-store" {
		t.Fatal("non-HTML response should not be rewritten")
	}
}
