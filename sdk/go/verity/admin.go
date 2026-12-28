package verity

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const adminDevicesPath = "/api/v1/admin/devices"

// AdminConfig configures an AdminClient.
type AdminConfig struct {
	APIKey     string        // required: full-scope admin API key (vak_...)
	ServerURL  string        // required: base URL of the Verity server
	Timeout    time.Duration // default 5s
	HTTPClient *http.Client  // optional
}

// Device is an enrolled Verity-gate device passport (Verity v3.1).
//
// Credential is the value returned by the server: the https://<host>/d/<vd_...>/
// URL in "url" mode or the raw vd_... token in "header" mode. It is blank for
// revoked or expired devices. URL and Token are derived from Credential for
// convenience (Token is extracted from a url-mode credential when present).
type Device struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	Host       string     `json:"host"`
	Mode       string     `json:"mode"`
	Credential string     `json:"credential"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	LastSeenAt *time.Time `json:"last_seen_at"`
	URL        string     `json:"-"`
	Token      string     `json:"-"`
}

// CreateDeviceRequest is the body of POST /api/v1/admin/devices.
type CreateDeviceRequest struct {
	Label       string `json:"label"`
	Host        string `json:"host"`
	Mode        string `json:"mode"` // "url" or "header"
	ExpiresDays int    `json:"expires_days"`
}

// AdminClient calls the Verity admin API for device passport management.
// It authenticates with a full-scope admin API key via Authorization: Bearer.
type AdminClient struct {
	apiKey     string
	serverURL  string
	httpClient *http.Client
	timeout    time.Duration
}

// NewAdminClient validates cfg and returns an AdminClient.
func NewAdminClient(cfg AdminConfig) (*AdminClient, error) {
	if strings.TrimSpace(cfg.APIKey) == "" {
		return nil, &Error{Code: CodeInvalidConfig, Message: "admin API key is required"}
	}
	raw, err := normalizeServerURL(cfg.ServerURL)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{}
	}
	return &AdminClient{apiKey: cfg.APIKey, serverURL: raw, httpClient: hc, timeout: timeout}, nil
}

// ListDevices returns all enrolled devices (GET /api/v1/admin/devices).
func (c *AdminClient) ListDevices(ctx context.Context) ([]Device, error) {
	var out struct {
		Devices []Device `json:"devices"`
	}
	status, err := c.doJSON(ctx, http.MethodGet, adminDevicesPath, nil, &out)
	if err != nil {
		return nil, err
	}
	if out.Devices == nil {
		return nil, &Error{Code: CodeInvalidServerResponse, Message: "malformed device response", StatusCode: status}
	}
	for i := range out.Devices {
		out.Devices[i].DeriveCredentialFields()
	}
	return out.Devices, nil
}

// CreateDevice enrolls a device passport (POST /api/v1/admin/devices). The
// returned device carries the newly signed credential.
func (c *AdminClient) CreateDevice(ctx context.Context, req CreateDeviceRequest) (*Device, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, &Error{Code: CodeInvalidConfig, Message: "failed to encode request"}
	}
	var out struct {
		Device *Device `json:"device"`
	}
	status, err := c.doJSON(ctx, http.MethodPost, adminDevicesPath, payload, &out)
	if err != nil {
		return nil, err
	}
	if out.Device == nil {
		return nil, &Error{Code: CodeInvalidServerResponse, Message: "malformed device response", StatusCode: status}
	}
	out.Device.DeriveCredentialFields()
	return out.Device, nil
}

// RevokeDevice revokes a device immediately (DELETE /api/v1/admin/devices/{id}).
// The returned device has a blank Credential.
func (c *AdminClient) RevokeDevice(ctx context.Context, id string) (*Device, error) {
	var out struct {
		Device *Device `json:"device"`
	}
	path := adminDevicesPath + "/" + url.PathEscape(id)
	status, err := c.doJSON(ctx, http.MethodDelete, path, nil, &out)
	if err != nil {
		return nil, err
	}
	if out.Device == nil {
		return nil, &Error{Code: CodeInvalidServerResponse, Message: "malformed device response", StatusCode: status}
	}
	out.Device.DeriveCredentialFields()
	return out.Device, nil
}

// DeriveCredentialFields populates URL and Token from Credential.
func (d *Device) DeriveCredentialFields() {
	d.URL, d.Token = "", ""
	if d.Credential == "" {
		return
	}
	switch d.Mode {
	case "url":
		if strings.HasPrefix(d.Credential, "https://") {
			d.URL = d.Credential
		}
		if i := strings.Index(d.Credential, "/d/"); i >= 0 {
			rest := strings.TrimSuffix(d.Credential[i+3:], "/")
			if rest != "" && !strings.Contains(rest, "/") {
				d.Token = rest
			}
		}
	case "header":
		d.Token = d.Credential
	}
}

func (c *AdminClient) doJSON(ctx context.Context, method, path string, payload []byte, out any) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > c.timeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.serverURL+path, body)
	if err != nil {
		return 0, &Error{Code: CodeInvalidConfig, Message: "failed to build request: " + err.Error()}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, &Error{Code: CodeServerUnreachable, Message: err.Error()}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, &Error{Code: CodeServerUnreachable, Message: err.Error()}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, errorFromHTTP(resp.StatusCode, raw)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return resp.StatusCode, &Error{Code: CodeInvalidServerResponse, Message: "malformed device response", StatusCode: resp.StatusCode}
	}
	return resp.StatusCode, nil
}
