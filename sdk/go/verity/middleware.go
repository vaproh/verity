package verity

import (
	"encoding/json"
	"errors"
	"net/http"
)

// Middleware verifies the Verity token on every request before calling next.
// Failures are written as JSON {"error":{"code":...,"message":...}} with
// Cache-Control: no-store; next is never called on failure.
func Middleware(cfg Config, next http.Handler) http.Handler {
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
		resp, err := client.SiteVerify(r.Context(), token, RemoteIP(r, cfg))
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
		next.ServeHTTP(w, r)
	})
}

func statusForCode(code string) int {
	switch code {
	case CodeMissingToken, CodeInvalidToken, CodeTokenExpiredOrUsed, CodeActionMismatch, CodeVerificationFailed:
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
