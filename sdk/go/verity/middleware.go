package verity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// MiddlewareOption configures optional verification enforcement.
type MiddlewareOption func(*middlewareOptions)

type middlewareOptions struct {
	requireAssurance int
	allowLimited     bool
}

// WithRequireAssurance rejects successful responses whose assurance is lower
// than level with 403 insufficient_assurance.
func WithRequireAssurance(level int) MiddlewareOption {
	return func(o *middlewareOptions) { o.requireAssurance = level }
}

// WithAllowLimited permits agent tokens with access="limited". By default
// limited tokens are rejected with 403 limited_access.
func WithAllowLimited(allow bool) MiddlewareOption {
	return func(o *middlewareOptions) { o.allowLimited = allow }
}

type resultContextKey struct{}

// ResultFromContext returns the verified siteverify response stored by
// Middleware, or nil when the request was not verified by it.
func ResultFromContext(ctx context.Context) *SiteVerifyResponse {
	if ctx == nil {
		return nil
	}
	resp, _ := ctx.Value(resultContextKey{}).(*SiteVerifyResponse)
	return resp
}

// Middleware verifies the Verity token on every request before calling next.
// Failures are written as JSON {"error":{"code":...,"message":...}} with
// Cache-Control: no-store; next is never called on failure.
func Middleware(cfg Config, next http.Handler, opts ...MiddlewareOption) http.Handler {
	options := middlewareOptions{}
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}
	client, err := NewClient(cfg)
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeError(w, r, cfg, &Error{Code: CodeInvalidConfig, Message: "verity middleware is misconfigured: " + err.Error()}, http.StatusInternalServerError)
		})
	}
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := TokenFromRequest(r, cfg)
		if token == "" {
			writeError(w, r, cfg, &Error{Code: CodeMissingToken, Message: "missing verification token"}, http.StatusForbidden)
			return
		}
		resp, err := client.SiteVerifyAction(r.Context(), token, RemoteIP(r, cfg), cfg.Action)
		if err != nil {
			var verr *Error
			if !errors.As(err, &verr) {
				verr = &Error{Code: CodeVerificationFailed, Message: err.Error()}
			}
			writeError(w, r, cfg, verr, statusForCode(verr.Code))
			return
		}
		if cfg.Action != "" && resp.Action != cfg.Action {
			writeError(w, r, cfg, &Error{Code: CodeActionMismatch, Message: "verification token was issued for a different action"}, http.StatusForbidden)
			return
		}
		if resp.Access != "" && resp.Access != "full" && !(resp.Access == "limited" && options.allowLimited) {
			message := "access level is not allowed"
			if resp.Access == "limited" {
				message = "limited access token is not allowed"
			}
			writeError(w, r, cfg, &Error{Code: CodeLimitedAccess, Message: message}, http.StatusForbidden)
			return
		}
		if options.requireAssurance > 0 && resp.Assurance < options.requireAssurance {
			writeError(w, r, cfg, &Error{Code: CodeInsufficientAssurance, Message: "verification assurance is below the required level"}, http.StatusForbidden)
			return
		}
		if r.Context() != nil {
			r = r.WithContext(context.WithValue(r.Context(), resultContextKey{}, resp))
		}
		next.ServeHTTP(w, r)
	})
}

func statusForCode(code string) int {
	switch code {
	case CodeMissingToken, CodeInvalidToken, CodeTokenExpiredOrUsed, CodeActionMismatch,
		CodeIPMismatch, CodeMissingRemoteIP, CodeInsufficientAssurance, CodeLimitedAccess, CodeVerificationFailed:
		return http.StatusForbidden
	case CodeRateLimited:
		return http.StatusTooManyRequests
	default:
		return http.StatusBadGateway
	}
}

func writeError(w http.ResponseWriter, r *http.Request, cfg Config, verr *Error, status int) {
	if cfg.OnError != nil && cfg.OnError(w, r, verr) {
		return
	}
	WriteJSONError(w, status, verr.Code, verr.Message)
}

// WriteJSONError writes the standard Verity JSON error body.
func WriteJSONError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{"code": code, "message": message},
	})
}
