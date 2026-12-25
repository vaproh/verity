// Package session collects risk signals from server-side session facts.
package session

import (
	"strings"

	"github.com/vaproh/verity/internal/domain"
)

func sig(name string, value any, conf float64, available bool, explanation, disposition string, points int) domain.Signal {
	return domain.Signal{
		Name:        name,
		Category:    domain.CategorySession,
		Value:       value,
		Confidence:  conf,
		Available:   available,
		Explanation: explanation,
		Disposition: disposition,
		Points:      points,
	}
}

func unavailable(name, explanation string) domain.Signal {
	return sig(name, "unavailable", 0, false, explanation, domain.DispositionUnknown, 0)
}

// Collect returns the session risk signals for in.
func Collect(in *domain.RiskInput) []domain.Signal {
	var s domain.SessionFacts
	if in != nil {
		s = in.Session
	}
	out := make([]domain.Signal, 0, 4)

	// session.token
	switch {
	case s.TokenInvalid:
		out = append(out, sig("session.token", "invalid", 0.9, true, "unknown, expired or wrong-site session token supplied", domain.DispositionSuspicious, 30))
	case s.TokenValid:
		out = append(out, sig("session.token", "valid", 0.5, true, "existing valid session token", domain.DispositionNormal, 0))
	case s.New:
		out = append(out, sig("session.token", "new", 0.8, true, "new session: no history yet", domain.DispositionUnknown, 10))
	default:
		out = append(out, unavailable("session.token", "no session state reported"))
	}

	// session.cookie
	switch strings.ToLower(strings.TrimSpace(s.CookieStatus)) {
	case "mismatch":
		out = append(out, sig("session.cookie", "mismatch", 0.8, true, "session cookie does not match the session token in the request", domain.DispositionSuspicious, 15))
	case "match":
		out = append(out, sig("session.cookie", "match", 0.5, true, "session cookie matches the request session", domain.DispositionNormal, 0))
	default:
		out = append(out, unavailable("session.cookie", "no session cookie present"))
	}

	existing := s.TokenValid && !s.New

	// session.ua
	if !existing {
		out = append(out, unavailable("session.ua", "no existing valid session to compare User-Agent"))
	} else if s.UAChanged {
		out = append(out, sig("session.ua", "changed", 0.7, true, "User-Agent changed during an existing session", domain.DispositionSuspicious, 12))
	} else {
		out = append(out, sig("session.ua", "unchanged", 0.5, true, "User-Agent matches the session's original User-Agent", domain.DispositionNormal, 0))
	}

	// session.history
	if !existing {
		out = append(out, unavailable("session.history", "no existing valid session history"))
	} else if s.VerifiedCount > 0 {
		out = append(out, sig("session.history", s.VerifiedCount, 0.8, true, "previously verified session", domain.DispositionNormal, -8))
	} else {
		out = append(out, sig("session.history", 0, 0.5, true, "existing session with no prior verifications", domain.DispositionNormal, 0))
	}

	return out
}
