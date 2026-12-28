package api_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"time"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/gatedevice"
)

func TestAdminDevicesLifecycleAndCheck(t *testing.T) {
	const secret = "device-test-secret-0123456789-abcdef"
	a := newAPITest(t, func(c *config.Config) { c.Gate.DeviceSecret = secret })
	csrf := a.login()
	headers := map[string]string{"X-CSRF-Token": csrf, "Origin": a.baseURL}

	resp, data := a.json("POST", "/api/v1/admin/devices", map[string]any{
		"label": "Pixel 9", "host": "Media.Example.com", "mode": "url", "expires_days": 30,
	}, headers)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create device = %d %s", resp.StatusCode, data)
	}
	var created struct {
		Device struct {
			ID, Label, Host, Mode, Credential string
		} `json:"device"`
	}
	if err := json.Unmarshal(data, &created); err != nil {
		t.Fatal(err)
	}
	if created.Device.ID == "" || created.Device.Host != "media.example.com" || created.Device.Mode != "url" ||
		!strings.HasPrefix(created.Device.Credential, "https://media.example.com/d/vd_") {
		t.Fatalf("created device = %+v", created.Device)
	}
	tokenStr := strings.TrimSuffix(strings.TrimPrefix(created.Device.Credential, "https://media.example.com/d/"), "/")
	payload, ok := gatedevice.Verify(secret, tokenStr, time.Now().UTC())
	if !ok || payload.ID != created.Device.ID || payload.Host != "media.example.com" {
		t.Fatalf("signed token = %+v, %v", payload, ok)
	}

	resp, data = a.json("GET", "/api/v1/admin/devices", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), created.Device.ID) {
		t.Fatalf("list devices = %d %s", resp.StatusCode, data)
	}

	// Gate calls the public check endpoint. The signed token is active.
	resp, data = a.pubJSON("POST", "/api/v1/gate/device-check", map[string]string{"token": tokenStr}, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"active":true`) {
		t.Fatalf("device check active = %d %s", resp.StatusCode, data)
	}
	if cors := resp.Header.Get("Access-Control-Allow-Origin"); cors != "" {
		t.Fatalf("device check should not be CORS-reflected: %q", cors)
	}
	// Tampered token is inactive.
	resp, data = a.pubJSON("POST", "/api/v1/gate/device-check", map[string]string{"token": tokenStr + "x"}, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"active":false`) {
		t.Fatalf("tampered device check = %d %s", resp.StatusCode, data)
	}

	// Validation failures and missing secret.
	resp, _ = a.json("POST", "/api/v1/admin/devices", map[string]any{"label": "x", "host": "not a host", "mode": "url", "expires_days": 30}, headers)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("bad host status = %d", resp.StatusCode)
	}
	resp, _ = a.json("POST", "/api/v1/admin/devices", map[string]any{"label": "x", "host": "media.example.com", "mode": "bogus", "expires_days": 30}, headers)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("bad mode status = %d", resp.StatusCode)
	}

	// Revoke makes the check inactive and clears the shown credential.
	resp, data = a.json("DELETE", "/api/v1/admin/devices/"+created.Device.ID, nil, headers)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), `"credential":""`) {
		t.Fatalf("revoke = %d %s", resp.StatusCode, data)
	}
	resp, data = a.pubJSON("POST", "/api/v1/gate/device-check", map[string]string{"token": tokenStr}, nil)
	if !strings.Contains(string(data), `"active":false`) {
		t.Fatalf("revoked check = %d %s", resp.StatusCode, data)
	}
	resp, _ = a.json("DELETE", "/api/v1/admin/devices/missing", nil, headers)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing revoke = %d", resp.StatusCode)
	}
}

func TestAdminDevicesUnavailableWithoutSecret(t *testing.T) {
	a := newAPITest(t, nil)
	csrf := a.login()
	resp, data := a.json("POST", "/api/v1/admin/devices", map[string]any{"label": "x", "host": "media.example.com", "mode": "url", "expires_days": 30}, map[string]string{"X-CSRF-Token": csrf, "Origin": a.baseURL})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("create without secret = %d %s", resp.StatusCode, data)
	}
}
