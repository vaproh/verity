package verity

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTokenFromRequestOrder(t *testing.T) {
	// Header beats bearer beats form/query.
	r := httptest.NewRequest(http.MethodPost, "/x?verity_token=query", strings.NewReader(url.Values{"verity_token": {"form"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer bearer-token")
	r.Header.Set("X-Verity-Token", "  header-token  ")
	if got := TokenFromRequest(r, Config{}); got != "header-token" {
		t.Fatalf("header: got %q", got)
	}

	r2 := httptest.NewRequest(http.MethodPost, "/x?verity_token=query", strings.NewReader(url.Values{"verity_token": {"form"}}.Encode()))
	r2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r2.Header.Set("Authorization", "bEaReR   bearer-token  ")
	if got := TokenFromRequest(r2, Config{}); got != "bearer-token" {
		t.Fatalf("bearer: got %q", got)
	}

	r3 := httptest.NewRequest(http.MethodPost, "/x?verity_token=query", strings.NewReader(url.Values{"verity_token": {" form-token "}}.Encode()))
	r3.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got := TokenFromRequest(r3, Config{}); got != "form-token" {
		t.Fatalf("form: got %q", got)
	}

	r4 := httptest.NewRequest(http.MethodGet, "/x?verity_token=query-token", nil)
	if got := TokenFromRequest(r4, Config{}); got != "query-token" {
		t.Fatalf("query: got %q", got)
	}
}

func TestTokenFromRequestEmpty(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	if got := TokenFromRequest(r, Config{}); got != "" {
		t.Fatalf("got %q, want empty", got)
	}
	r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	if got := TokenFromRequest(r, Config{}); got != "" {
		t.Fatalf("basic auth: got %q, want empty", got)
	}
	if got := TokenFromRequest(nil, Config{}); got != "" {
		t.Fatalf("nil request: got %q", got)
	}
}

func TestTokenFromRequestBearerAnyToken(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Set("Authorization", "Bearer abc123")
	if got := TokenFromRequest(r, Config{}); got != "abc123" {
		t.Fatalf("got %q", got)
	}
}

func TestTokenFromRequestCustomSourceAndField(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/x?captcha=field-token", nil)
	if got := TokenFromRequest(r, Config{TokenField: "captcha"}); got != "field-token" {
		t.Fatalf("custom field: got %q", got)
	}
	src := func(r *http.Request) string { return "custom-token" }
	r.Header.Set("X-Verity-Token", "header-token")
	if got := TokenFromRequest(r, Config{TokenSource: src}); got != "custom-token" {
		t.Fatalf("custom source: got %q", got)
	}
	// Empty custom source falls through to headers.
	r2 := httptest.NewRequest(http.MethodGet, "/x", nil)
	r2.Header.Set("X-Verity-Token", "header-token")
	if got := TokenFromRequest(r2, Config{TokenSource: func(*http.Request) string { return "  " }}); got != "header-token" {
		t.Fatalf("fallthrough: got %q", got)
	}
}

func TestTokenFromRequestJSONBodyNotConsumed(t *testing.T) {
	body := `{"verity_token":"in-json","email":"a@b.c"}`
	r := httptest.NewRequest(http.MethodPost, "/x?verity_token=query-ignored", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	if got := TokenFromRequest(r, Config{}); got != "" {
		t.Fatalf("got %q, want empty for JSON body", got)
	}
	read, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(read) != body {
		t.Fatalf("body was consumed/modified: %q", read)
	}
}

func TestTokenFromRequestVendorJSONAndMultipart(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/x?verity_token=q", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/merge-patch+json")
	if got := TokenFromRequest(r, Config{}); got != "" {
		t.Fatalf("got %q, want empty for +json", got)
	}

	var buf strings.Builder
	mw := multipartWriter(t, &buf, "verity_token", "multi-token")
	rm := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(buf.String()))
	rm.Header.Set("Content-Type", mw)
	if got := TokenFromRequest(rm, Config{}); got != "multi-token" {
		t.Fatalf("multipart: got %q", got)
	}
}

func multipartWriter(t *testing.T, buf *strings.Builder, field, value string) string {
	t.Helper()
	const boundary = "verityboundary"
	buf.WriteString("--" + boundary + "\r\n")
	buf.WriteString(`Content-Disposition: form-data; name="` + field + `"` + "\r\n\r\n")
	buf.WriteString(value + "\r\n")
	buf.WriteString("--" + boundary + "--\r\n")
	return "multipart/form-data; boundary=" + boundary
}

func TestTokenFromRequestBodyCap(t *testing.T) {
	big := url.Values{"verity_token": {"token"}, "pad": {strings.Repeat("a", maxFormBodyBytes+10)}}.Encode()
	r := httptest.NewRequest(http.MethodPost, "/x?verity_token=query", strings.NewReader(big))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if r.ContentLength <= maxFormBodyBytes {
		t.Fatalf("test setup: ContentLength = %d", r.ContentLength)
	}
	if got := TokenFromRequest(r, Config{}); got != "" {
		t.Fatalf("oversized form body should be skipped, got %q", got)
	}
}

func TestTokenFromRequestChunkedBodyIsBounded(t *testing.T) {
	big := url.Values{"verity_token": {"token"}, "pad": {strings.Repeat("a", maxFormBodyBytes+10)}}.Encode()
	r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(big))
	r.ContentLength = -1 // simulate Transfer-Encoding: chunked
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got := TokenFromRequest(r, Config{}); got != "" {
		t.Fatalf("oversized chunked form body must not yield a token, got %q", got)
	}
	// Small chunked bodies still work.
	small := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader("verity_token=chunked-ok"))
	small.ContentLength = -1
	small.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if got := TokenFromRequest(small, Config{}); got != "chunked-ok" {
		t.Fatalf("small chunked form body: got %q", got)
	}
}

func TestTimeoutCapsLongerCallerDeadline(t *testing.T) {
	if testing.Short() {
		t.Skip("uses a slow test server")
	}
	var elapsed time.Duration
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(1500 * time.Millisecond):
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c, err := NewClient(Config{SecretKey: "vsk_test", ServerURL: srv.URL, Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute) // much longer than cfg.Timeout
	defer cancel()
	start := time.Now()
	_, err = c.SiteVerify(ctx, "vfy_x", "")
	elapsed = time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("client Timeout was not applied over a longer caller deadline (took %s)", elapsed)
	}
}

func TestTokenFromRequestJSONWithTokenHeader(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(`{"a":1}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Verity-Token", "hdr")
	if got := TokenFromRequest(r, Config{}); got != "hdr" {
		t.Fatalf("got %q", got)
	}
}

func TestRemoteIP(t *testing.T) {
	tests := []struct {
		remote string
		want   string
	}{
		{"203.0.113.5:43210", "203.0.113.5"},
		{"[2001:db8::1]:443", "2001:db8::1"},
		{"203.0.113.9", "203.0.113.9"},
		{"", ""},
	}
	for _, tc := range tests {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = tc.remote
		if got := RemoteIP(r, Config{}); got != tc.want {
			t.Fatalf("RemoteIP(%q) = %q, want %q", tc.remote, got, tc.want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	custom := Config{RemoteIP: func(r *http.Request) string { return r.Header.Get("X-Forwarded-For") }}
	if got := RemoteIP(r, custom); got != "198.51.100.7" {
		t.Fatalf("custom RemoteIP = %q", got)
	}
}
