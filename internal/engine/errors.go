package engine

import (
	"errors"
	"fmt"
	"net/http"
)

// Error is a typed, client-safe engine error with a stable code.
type Error struct {
	Code       string
	Message    string
	Status     int
	RetryAfter int // seconds, optional (429 responses)
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

func errf(status int, code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...), Status: status}
}

// AsError extracts an *Error from err, if any.
func AsError(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// Stable error codes returned by the engine.
const (
	CodeInvalidRequest     = "invalid_request"
	CodeInvalidSiteKey     = "invalid_sitekey"
	CodeOriginNotAllowed   = "origin_not_allowed"
	CodeRateLimited        = "rate_limited"
	CodeRiskBlocked        = "risk_blocked"
	CodeChallengeNotFound  = "challenge_not_found"
	CodeSessionMismatch    = "session_mismatch"
	CodeChallengeExpired   = "challenge_expired"
	CodeChallengeExhausted = "challenge_exhausted"
	CodeAlreadyVerified    = "already_verified"
	CodeVerificationBusy   = "verification_in_progress"
	CodeInvalidState       = "invalid_state"
	CodeInternal           = "internal_error"
	CodeTicketRequired     = "ticket_required"
	CodeAgentBlocked       = "agent_blocked"
	CodeTrafficBlocked     = "traffic_blocked"
	CodeAgentQuota         = "agent_quota_exceeded"
	CodeBrowserRequired    = "browser_required"
	CodePolicyBlocked      = "policy_blocked"
)

// Siteverify error codes (reCAPTCHA-style).
const (
	SiteVerifyMissingSecret   = "missing-input-secret"
	SiteVerifyInvalidSecret   = "invalid-input-secret"
	SiteVerifyMissingResponse = "missing-input-response"
	SiteVerifyInvalidResponse = "invalid-input-response"
	SiteVerifyTimeoutOrUsed   = "timeout-or-duplicate"
	SiteVerifyActionMismatch  = "action-mismatch"
	SiteVerifyIPMismatch      = "ip-mismatch"
	SiteVerifyMissingRemoteIP = "missing-input-remoteip"
)

func internalErr(_ error) *Error {
	return &Error{Code: CodeInternal, Message: "internal error", Status: http.StatusInternalServerError}
}

// Admin sign-in challenge sentinel errors.
var (
	ErrAdminChallengeRequired = errors.New("admin: login challenge required")
	ErrInvalidAdminChallenge  = errors.New("admin: invalid login challenge")
)
