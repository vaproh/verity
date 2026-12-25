package session_test

import (
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/risk/collectors/session"
)

func byName(signals []domain.Signal) map[string]domain.Signal {
	m := make(map[string]domain.Signal, len(signals))
	for _, s := range signals {
		m[s.Name] = s
	}
	return m
}

func TestCollectNilAndEmpty(t *testing.T) {
	for _, in := range []*domain.RiskInput{nil, {}} {
		signals := session.Collect(in)
		if len(signals) != 4 {
			t.Fatalf("got %d signals, want 4", len(signals))
		}
		for _, s := range signals {
			if s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
				t.Fatalf("empty facts signal %s = %+v, want unavailable", s.Name, s)
			}
		}
	}
}

func TestTokenAndCookie(t *testing.T) {
	m := byName(session.Collect(&domain.RiskInput{Session: domain.SessionFacts{TokenInvalid: true}}))
	if s := m["session.token"]; !s.Available || s.Points != 30 || s.Confidence != 0.9 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("invalid token = %+v", s)
	}
	m = byName(session.Collect(&domain.RiskInput{Session: domain.SessionFacts{TokenValid: true}}))
	if s := m["session.token"]; !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("valid token = %+v", s)
	}
	m = byName(session.Collect(&domain.RiskInput{Session: domain.SessionFacts{New: true}}))
	if s := m["session.token"]; !s.Available || s.Points != 10 || s.Confidence != 0.8 || s.Disposition != domain.DispositionUnknown {
		t.Fatalf("new session = %+v", s)
	}

	m = byName(session.Collect(&domain.RiskInput{Session: domain.SessionFacts{TokenValid: true, CookieStatus: "mismatch"}}))
	if s := m["session.cookie"]; !s.Available || s.Points != 15 || s.Confidence != 0.8 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("cookie mismatch = %+v", s)
	}
	m = byName(session.Collect(&domain.RiskInput{Session: domain.SessionFacts{TokenValid: true, CookieStatus: "match"}}))
	if s := m["session.cookie"]; !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("cookie match = %+v", s)
	}
	m = byName(session.Collect(&domain.RiskInput{Session: domain.SessionFacts{TokenValid: true, CookieStatus: "none"}}))
	if s := m["session.cookie"]; s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
		t.Fatalf("cookie none = %+v, want unavailable", s)
	}
}

func TestUAAndHistory(t *testing.T) {
	existing := domain.SessionFacts{TokenValid: true, UAChanged: true, VerifiedCount: 0}
	m := byName(session.Collect(&domain.RiskInput{Session: existing}))
	if s := m["session.ua"]; !s.Available || s.Points != 12 || s.Confidence != 0.7 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("ua changed = %+v", s)
	}
	if s := m["session.history"]; !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("history 0 verified = %+v", s)
	}

	verified := domain.SessionFacts{TokenValid: true, VerifiedCount: 3, UAChanged: false}
	m = byName(session.Collect(&domain.RiskInput{Session: verified}))
	if s := m["session.ua"]; !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("ua unchanged = %+v", s)
	}
	if s := m["session.history"]; !s.Available || s.Points != -8 || s.Confidence != 0.8 || s.Disposition != domain.DispositionNormal {
		t.Fatalf("history verified = %+v", s)
	}

	// A new session has no existing UA/history to compare.
	newSess := domain.SessionFacts{New: true, TokenValid: true, UAChanged: true, VerifiedCount: 5}
	m = byName(session.Collect(&domain.RiskInput{Session: newSess}))
	for _, name := range []string{"session.ua", "session.history"} {
		if s := m[name]; s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
			t.Fatalf("new session %s = %+v, want unavailable", name, s)
		}
	}
}
