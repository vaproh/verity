package browser_test

import (
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/risk/collectors/browser"
)

func byName(signals []domain.Signal) map[string]domain.Signal {
	m := make(map[string]domain.Signal, len(signals))
	for _, s := range signals {
		m[s.Name] = s
	}
	return m
}

func TestCollect(t *testing.T) {
	for _, in := range []*domain.RiskInput{nil, {}} {
		m := byName(browser.Collect(in))
		if len(m) != 3 {
			t.Fatalf("got %d signals, want 3", len(m))
		}
		if s := m["browser.report"]; !s.Available || s.Points != 15 || s.Confidence != 0.8 || s.Disposition != domain.DispositionSuspicious {
			t.Fatalf("missing report = %+v", s)
		}
		for _, name := range []string{"browser.capabilities", "browser.init"} {
			if s := m[name]; s.Available || s.Points != 0 || s.Disposition != domain.DispositionUnknown {
				t.Fatalf("%s without report = %+v, want unavailable", name, s)
			}
		}
	}

	clean := byName(browser.Collect(&domain.RiskInput{Browser: domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: true, InitMS: 14}}))
	for name, s := range clean {
		if !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal {
			t.Fatalf("clean %s = %+v, want normal 0", name, s)
		}
	}

	jsOff := byName(browser.Collect(&domain.RiskInput{Browser: domain.BrowserReport{Present: true, JS: false, WebCrypto: true, Worker: true, InitMS: 14}}))
	if s := jsOff["browser.report"]; s.Points != 25 || s.Confidence != 0.9 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("js=false report = %+v", s)
	}

	noCrypto := byName(browser.Collect(&domain.RiskInput{Browser: domain.BrowserReport{Present: true, JS: true, WebCrypto: false, Worker: true, InitMS: 14}}))
	if s := noCrypto["browser.capabilities"]; !s.Available || s.Points != 6 || s.Confidence != 0.6 || s.Disposition != domain.DispositionSuspicious {
		t.Fatalf("missing webcrypto = %+v", s)
	}
	noWorker := byName(browser.Collect(&domain.RiskInput{Browser: domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: false, InitMS: 14}}))
	if s := noWorker["browser.capabilities"]; !s.Available || s.Points != 4 || s.Confidence != 0.5 || s.Disposition != domain.DispositionUnknown {
		t.Fatalf("missing worker = %+v", s)
	}

	for _, ms := range []int{-5, 0, 5001, 999999} {
		m := byName(browser.Collect(&domain.RiskInput{Browser: domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: true, InitMS: ms}}))
		if s := m["browser.init"]; !s.Available || s.Points != 6 || s.Confidence != 0.6 || s.Disposition != domain.DispositionSuspicious {
			t.Fatalf("init %d = %+v, want suspicious 6", ms, s)
		}
	}
	for _, ms := range []int{1, 5000} {
		m := byName(browser.Collect(&domain.RiskInput{Browser: domain.BrowserReport{Present: true, JS: true, WebCrypto: true, Worker: true, InitMS: ms}}))
		if s := m["browser.init"]; s.Points != 0 || s.Disposition != domain.DispositionNormal {
			t.Fatalf("init %d = %+v, want normal", ms, s)
		}
	}
}
