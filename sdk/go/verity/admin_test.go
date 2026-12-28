package verity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewAdminClientValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     AdminConfig
		wantErr bool
	}{
		{"missing key", AdminConfig{ServerURL: "https://captcha.example.com"}, true},
		{"blank key", AdminConfig{APIKey: "   ", ServerURL: "https://captcha.example.com"}, true},
		{"missing url", AdminConfig{APIKey: "vak_abc"}, true},
		{"relative url", AdminConfig{APIKey: "vak_abc", ServerURL: "/api"}, true},
		{"ftp url", AdminConfig{APIKey: "vak_abc", ServerURL: "ftp://captcha.example.com"}, true},
		{"valid", AdminConfig{APIKey: "vak_abc", ServerURL: "https://captcha.example.com/"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewAdminClient(tc.cfg)
			if tc.wantErr {
				var verr *Error
				if !errors.As(err, &verr) || verr.Code != CodeInvalidConfig {
					t.Fatalf("expected invalid_config *Error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.timeout != defaultTimeout {
				t.Fatalf("default timeout = %v", c.timeout)
			}
		})
	}
}

func TestAdminListDevices(t *testing.T) {
	var gotMethod, gotPath, gotAuth, gotAccept string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotAccept = r.Header.Get("Accept")
		if r.URL.RawQuery != "" {
			t.Errorf("unexpected query: %q", r.URL.RawQuery)
		}
		io.WriteString(w, `{"devices":[
			{"id":"dev_1","label":"TV","host":"media.example.com","mode":"url","credential":"https://media.example.com/d/vd_abc.def/","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-04-01T00:00:00Z","revoked_at":null,"last_seen_at":"2026-01-02T00:00:00Z"},
			{"id":"dev_2","label":"Box","host":"tv.example.com","mode":"header","credential":"vd_xyz.123","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-04-01T00:00:00Z","revoked_at":null,"last_seen_at":null},
			{"id":"dev_3","label":"Old","host":"old.example.com","mode":"header","credential":"","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-04-01T00:00:00Z","revoked_at":"2026-01-03T00:00:00Z","last_seen_at":null}
		]}`)
	}))
	defer srv.Close()

	c, err := NewAdminClient(AdminConfig{APIKey: "vak_secret", ServerURL: srv.URL + "/"})
	if err != nil {
		t.Fatal(err)
	}
	devices, err := c.ListDevices(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/api/v1/admin/devices" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	if gotAuth != "Bearer vak_secret" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if gotAccept != "application/json" {
		t.Fatalf("Accept = %q", gotAccept)
	}
	if len(devices) != 3 {
		t.Fatalf("devices = %d", len(devices))
	}
	d0 := devices[0]
	if d0.ID != "dev_1" || d0.Label != "TV" || d0.Mode != "url" || d0.URL != d0.Credential || d0.Token != "vd_abc.def" {
		t.Fatalf("url device = %+v", d0)
	}
	if !d0.CreatedAt.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) || d0.LastSeenAt == nil {
		t.Fatalf("url device timestamps = %+v", d0)
	}
	d1 := devices[1]
	if d1.Token != "vd_xyz.123" || d1.URL != "" || d1.RevokedAt != nil || d1.LastSeenAt != nil {
		t.Fatalf("header device = %+v", d1)
	}
	d2 := devices[2]
	if d2.Credential != "" || d2.URL != "" || d2.Token != "" || d2.RevokedAt == nil {
		t.Fatalf("revoked device = %+v", d2)
	}
}

func TestAdminCreateDevice(t *testing.T) {
	var got map[string]any
	var gotMethod, gotPath, gotAuth, gotCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		gotAuth, gotCT = r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("bad request json: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"device":{"id":"dev_new","label":"Living room TV","host":"media.example.com","mode":"url","credential":"https://media.example.com/d/vd_new.tok/","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-04-01T00:00:00Z","revoked_at":null,"last_seen_at":null}}`)
	}))
	defer srv.Close()

	c, _ := NewAdminClient(AdminConfig{APIKey: "vak_secret", ServerURL: srv.URL})
	device, err := c.CreateDevice(context.Background(), CreateDeviceRequest{
		Label:       "Living room TV",
		Host:        "media.example.com",
		Mode:        "url",
		ExpiresDays: 90,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/admin/devices" || gotAuth != "Bearer vak_secret" || gotCT != "application/json" {
		t.Fatalf("request = %s %s auth=%q ct=%q", gotMethod, gotPath, gotAuth, gotCT)
	}
	if len(got) != 4 || got["label"] != "Living room TV" || got["host"] != "media.example.com" || got["mode"] != "url" || got["expires_days"] != float64(90) {
		t.Fatalf("body = %v", got)
	}
	if device.ID != "dev_new" || device.URL != device.Credential || device.Token != "vd_new.tok" {
		t.Fatalf("device = %+v", device)
	}
}

func TestAdminRevokeDevice(t *testing.T) {
	var gotMethod, gotPath, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotAuth = r.Method, r.URL.Path, r.Header.Get("Authorization")
		io.WriteString(w, `{"device":{"id":"dev_1","label":"TV","host":"media.example.com","mode":"url","credential":"","created_at":"2026-01-01T00:00:00Z","expires_at":"2026-04-01T00:00:00Z","revoked_at":"2026-01-03T00:00:00Z","last_seen_at":null}}`)
	}))
	defer srv.Close()

	c, _ := NewAdminClient(AdminConfig{APIKey: "vak_secret", ServerURL: srv.URL})
	device, err := c.RevokeDevice(context.Background(), "dev_1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotMethod != http.MethodDelete || gotPath != "/api/v1/admin/devices/dev_1" || gotAuth != "Bearer vak_secret" {
		t.Fatalf("request = %s %s auth=%q", gotMethod, gotPath, gotAuth)
	}
	if device.ID != "dev_1" || device.Credential != "" || device.URL != "" || device.Token != "" || device.RevokedAt == nil {
		t.Fatalf("device = %+v", device)
	}

	// Path segments are escaped.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/api/v1/admin/devices/dev%2F1" {
			t.Errorf("escaped path = %q", r.URL.EscapedPath())
		}
		io.WriteString(w, `{"device":{"id":"dev/1","mode":"header","credential":""}}`)
	}))
	defer srv2.Close()
	c2, _ := NewAdminClient(AdminConfig{APIKey: "vak_secret", ServerURL: srv2.URL})
	if _, err := c2.RevokeDevice(context.Background(), "dev/1"); err != nil {
		t.Fatal(err)
	}
}

func TestAdminErrors(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		body         string
		wantCode     string
		wantSentinel error
	}{
		{"401", 401, `{"error":{"code":"unauthorized","message":"invalid or revoked API key"}}`, "unauthorized", nil},
		{"403", 403, `{"error":{"code":"scope_forbidden","message":"admin API key scope does not allow device management"}}`, "scope_forbidden", nil},
		{"404", 404, `{"error":{"code":"not_found","message":"device not found"}}`, "not_found", nil},
		{"422", 422, `{"error":{"code":"validation_failed","message":"label must be between 1 and 64 characters"}}`, "validation_failed", nil},
		{"429", 429, `{"error":{"code":"rate_limited","message":"too many requests"}}`, CodeRateLimited, ErrRateLimited},
		{"503", 503, `{"error":{"code":"devices_unavailable","message":"device enrollment requires gate.device_secret"}}`, CodeServerUnreachable, ErrServerUnreachable},
		{"404 plain", 404, `not found`, CodeInvalidServerResponse, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c, _ := NewAdminClient(AdminConfig{APIKey: "vak_secret", ServerURL: srv.URL})
			_, err := c.ListDevices(context.Background())
			var verr *Error
			if !errors.As(err, &verr) {
				t.Fatalf("expected *Error, got %T %v", err, err)
			}
			if verr.Code != tc.wantCode || verr.StatusCode != tc.status {
				t.Fatalf("error = %+v", verr)
			}
			if tc.wantSentinel != nil && !errors.Is(err, tc.wantSentinel) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantSentinel)
			}
			if strings.Contains(verr.Error(), "vak_secret") {
				t.Fatalf("error leaked API key: %s", verr.Error())
			}
		})
	}
}

func TestAdminMalformedResponses(t *testing.T) {
	for _, body := range []string{`not json`, `{}`, `{"devices":null}`, `{"devices":"nope"}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, body)
		}))
		c, _ := NewAdminClient(AdminConfig{APIKey: "vak_secret", ServerURL: srv.URL})
		_, err := c.ListDevices(context.Background())
		var verr *Error
		if !errors.As(err, &verr) || verr.Code != CodeInvalidServerResponse {
			t.Fatalf("body %q: got %v", body, err)
		}
		if verr.StatusCode != 200 {
			t.Fatalf("body %q: status = %d", body, verr.StatusCode)
		}
		srv.Close()
	}
	for _, body := range []string{`{}`, `{"device":null}`, `{"device":"nope"}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusCreated)
			io.WriteString(w, body)
		}))
		c, _ := NewAdminClient(AdminConfig{APIKey: "vak_secret", ServerURL: srv.URL})
		_, err := c.CreateDevice(context.Background(), CreateDeviceRequest{Label: "x", Host: "x.example", Mode: "url", ExpiresDays: 1})
		var verr *Error
		if !errors.As(err, &verr) || verr.Code != CodeInvalidServerResponse || verr.StatusCode != http.StatusCreated {
			t.Fatalf("body %q: got %v", body, err)
		}
		srv.Close()
	}
}

func TestAdminTimeoutAndUnreachable(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)

	c, _ := NewAdminClient(AdminConfig{APIKey: "vak_secret", ServerURL: srv.URL, Timeout: 50 * time.Millisecond})
	start := time.Now()
	_, err := c.ListDevices(context.Background())
	if !errors.Is(err, ErrServerUnreachable) {
		t.Fatalf("timeout: expected ErrServerUnreachable, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}

	closed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := closed.URL
	closed.Close()
	c2, _ := NewAdminClient(AdminConfig{APIKey: "vak_secret", ServerURL: url})
	_, err = c2.ListDevices(context.Background())
	if !errors.Is(err, ErrServerUnreachable) {
		t.Fatalf("unreachable: expected ErrServerUnreachable, got %v", err)
	}
}
