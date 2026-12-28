// Package verity provides a server-side client and net/http middleware for
// verifying Verity CAPTCHA tokens via POST /api/v1/siteverify, plus a
// full-scope admin API key client for v3.1 device passport management.
package verity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultTimeout    = 5 * time.Second
	maxFormBodyBytes  = 1 << 20
	defaultTokenField = "verity_token"
	siteVerifyPath    = "/api/v1/siteverify"
)

// Error codes returned by the SDK and middleware.
const (
	CodeMissingToken          = "missing_token"
	CodeInvalidToken          = "invalid_token"
	CodeTokenExpiredOrUsed    = "token_expired_or_used"
	CodeActionMismatch        = "action_mismatch"
	CodeIPMismatch            = "ip_mismatch"
	CodeMissingRemoteIP       = "missing_remoteip"
	CodeInsufficientAssurance = "insufficient_assurance"
	CodeLimitedAccess         = "limited_access"
	CodeInvalidSecret         = "invalid_secret"
	CodeVerificationFailed    = "verification_failed"
	CodeRateLimited           = "rate_limited"
	CodeServerUnreachable     = "server_unreachable"
	CodeInvalidServerResponse = "invalid_server_response"
	CodeInvalidConfig         = "invalid_config"
)

// Sentinel errors for use with errors.Is.
var (
	ErrMissingToken          = errors.New("verity: missing token")
	ErrInvalidToken          = errors.New("verity: invalid token")
	ErrTokenExpiredOrUsed    = errors.New("verity: token expired or already used")
	ErrActionMismatch        = errors.New("verity: action mismatch")
	ErrIPMismatch            = errors.New("verity: ip mismatch")
	ErrMissingRemoteIP       = errors.New("verity: missing remote IP")
	ErrInsufficientAssurance = errors.New("verity: insufficient assurance")
	ErrLimitedAccess         = errors.New("verity: limited access")
	ErrInvalidSecret         = errors.New("verity: invalid site secret")
	ErrServerUnreachable     = errors.New("verity: server unreachable")
	ErrRateLimited           = errors.New("verity: rate limited")
	ErrVerificationFailed    = errors.New("verity: verification failed")
)

// Error is the typed error returned by SiteVerify and used by the middleware.
type Error struct {
	Code       string
	Message    string
	StatusCode int
	ErrorCodes []string
}

func (e *Error) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("verity: %s: %s", e.Code, e.Message)
	}
	return "verity: " + e.Code
}

// Unwrap maps the error code to one of the exported sentinel errors so callers
// can use errors.Is.
func (e *Error) Unwrap() error {
	switch e.Code {
	case CodeMissingToken:
		return ErrMissingToken
	case CodeInvalidToken:
		return ErrInvalidToken
	case CodeTokenExpiredOrUsed:
		return ErrTokenExpiredOrUsed
	case CodeActionMismatch:
		return ErrActionMismatch
	case CodeIPMismatch:
		return ErrIPMismatch
	case CodeMissingRemoteIP:
		return ErrMissingRemoteIP
	case CodeInsufficientAssurance:
		return ErrInsufficientAssurance
	case CodeLimitedAccess:
		return ErrLimitedAccess
	case CodeInvalidSecret:
		return ErrInvalidSecret
	case CodeRateLimited:
		return ErrRateLimited
	case CodeServerUnreachable:
		return ErrServerUnreachable
	case CodeVerificationFailed:
		return ErrVerificationFailed
	default:
		return nil
	}
}

// Config configures a Client and the middleware.
type Config struct {
	SecretKey   string                                                // required: vsk_...
	Action      string                                                // expected action for Middleware; empty = any action
	ServerURL   string                                                // required: base URL of the Verity server
	Timeout     time.Duration                                         // default 5s
	HTTPClient  *http.Client                                          // optional
	TokenSource func(*http.Request) string                            // optional custom token extraction
	TokenField  string                                                // form/query field name; default "verity_token"
	RemoteIP    func(*http.Request) string                            // optional; default parses r.RemoteAddr
	OnError     func(http.ResponseWriter, *http.Request, *Error) bool // optional custom error responses
}

// Client calls the Verity siteverify endpoint.
type Client struct {
	cfg        Config
	serverURL  string
	httpClient *http.Client
	timeout    time.Duration
}

// NewClient validates cfg and returns a Client.
func NewClient(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.SecretKey) == "" {
		return nil, &Error{Code: CodeInvalidConfig, Message: "secret key is required"}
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
	return &Client{cfg: cfg, serverURL: raw, httpClient: hc, timeout: timeout}, nil
}

func normalizeServerURL(serverURL string) (string, error) {
	raw := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if raw == "" {
		return "", &Error{Code: CodeInvalidConfig, Message: "server URL is required"}
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", &Error{Code: CodeInvalidConfig, Message: "server URL must be an absolute http(s) URL"}
	}
	return raw, nil
}

// AgentInfo describes the verified agent for agent_policy tokens.
type AgentInfo struct {
	Class    string `json:"class"`
	Crawler  string `json:"crawler"`
	Verified bool   `json:"verified"`
}

// SiteVerifyResponse is the response of POST /api/v1/siteverify.
type SiteVerifyResponse struct {
	Success       bool       `json:"success"`
	SiteKey       string     `json:"sitekey"`
	Action        string     `json:"action"`
	Hostname      string     `json:"hostname"`
	ChallengeTS   time.Time  `json:"challenge_ts"`
	ChallengeType string     `json:"challenge_type"`
	ErrorCodes    []string   `json:"error-codes"`
	Assurance     int        `json:"assurance"`
	Access        string     `json:"access,omitempty"`
	Agent         *AgentInfo `json:"agent,omitempty"`
}

type siteVerifyRequest struct {
	Secret   string `json:"secret"`
	Response string `json:"response"`
	RemoteIP string `json:"remoteip,omitempty"`
	Action   string `json:"action,omitempty"`
}

type apiErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// SiteVerify redeems a token with the Verity server. When the server reports
// success=false, the parsed response is returned together with a *Error.
func (c *Client) SiteVerify(ctx context.Context, token, remoteIP string) (*SiteVerifyResponse, error) {
	return c.siteVerify(ctx, token, remoteIP, c.cfg.Action)
}

// SiteVerifyAction redeems a token while sending an explicit expected action to
// siteverify. An empty action omits the field.
func (c *Client) SiteVerifyAction(ctx context.Context, token, remoteIP, action string) (*SiteVerifyResponse, error) {
	return c.siteVerify(ctx, token, remoteIP, action)
}

func (c *Client) siteVerify(ctx context.Context, token, remoteIP, action string) (*SiteVerifyResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Apply the client timeout unless the caller already set a shorter deadline.
	if dl, ok := ctx.Deadline(); !ok || time.Until(dl) > c.timeout {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}

	payload, err := json.Marshal(siteVerifyRequest{Secret: c.cfg.SecretKey, Response: token, RemoteIP: remoteIP, Action: action})
	if err != nil {
		return nil, &Error{Code: CodeInvalidConfig, Message: "failed to encode request"}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.serverURL+siteVerifyPath, bytes.NewReader(payload))
	if err != nil {
		return nil, &Error{Code: CodeInvalidConfig, Message: "failed to build request: " + err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, &Error{Code: CodeServerUnreachable, Message: err.Error()}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, &Error{Code: CodeServerUnreachable, Message: err.Error()}
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, errorFromHTTP(resp.StatusCode, body)
	}

	var out SiteVerifyResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, &Error{Code: CodeInvalidServerResponse, Message: "malformed siteverify response", StatusCode: resp.StatusCode}
	}
	if out.Success {
		return &out, nil
	}
	code, message := mapErrorCodes(out.ErrorCodes)
	return &out, &Error{
		Code:       code,
		Message:    message,
		StatusCode: resp.StatusCode,
		ErrorCodes: out.ErrorCodes,
	}
}

func errorFromHTTP(status int, body []byte) *Error {
	var env apiErrorEnvelope
	hasJSON := json.Unmarshal(body, &env) == nil && env.Error.Code != ""
	if status == http.StatusTooManyRequests {
		msg := "rate limited"
		if hasJSON && env.Error.Message != "" {
			msg = env.Error.Message
		}
		return &Error{Code: CodeRateLimited, Message: msg, StatusCode: status}
	}
	if status >= 500 {
		msg := fmt.Sprintf("verity server returned HTTP %d", status)
		return &Error{Code: CodeServerUnreachable, Message: msg, StatusCode: status}
	}
	if hasJSON {
		return &Error{Code: env.Error.Code, Message: env.Error.Message, StatusCode: status}
	}
	return &Error{Code: CodeInvalidServerResponse, Message: fmt.Sprintf("unexpected HTTP %d from verity server", status), StatusCode: status}
}

func mapErrorCodes(codes []string) (string, string) {
	first := ""
	if len(codes) > 0 {
		first = codes[0]
	}
	switch first {
	case "missing-input-secret", "invalid-input-secret":
		return CodeInvalidSecret, "site secret key was rejected by the verity server"
	case "missing-input-response":
		return CodeMissingToken, "missing verification token"
	case "invalid-input-response":
		return CodeInvalidToken, "invalid verification token"
	case "timeout-or-duplicate":
		return CodeTokenExpiredOrUsed, "verification token expired or was already used"
	case "action-mismatch":
		return CodeActionMismatch, "verification token was issued for a different action"
	case "ip-mismatch":
		return CodeIPMismatch, "verification token was issued for a different IP address"
	case "missing-input-remoteip":
		return CodeMissingRemoteIP, "remoteip is required for this verification"
	default:
		if first != "" {
			return CodeVerificationFailed, "verification failed: " + first
		}
		return CodeVerificationFailed, "verification failed"
	}
}
