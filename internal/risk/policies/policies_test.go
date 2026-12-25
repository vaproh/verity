package policies_test

import (
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/risk/policies"
)

func TestDefault(t *testing.T) {
	p := policies.Default()
	def := domain.DefaultSiteConfig().Risk
	if p.Thresholds != def.Thresholds {
		t.Fatalf("thresholds = %+v, want %+v", p.Thresholds, def.Thresholds)
	}
	if p.Collectors != def.Collectors {
		t.Fatalf("collectors = %+v, want %+v", p.Collectors, def.Collectors)
	}
	if p.Baseline != 0 || p.MinScore != 0 || p.MaxScore != 100 {
		t.Fatalf("bounds = %d/%d/%d, want 0/0/100", p.Baseline, p.MinScore, p.MaxScore)
	}
	if len(p.Weights) != len(policies.DefaultWeights) || len(p.Weights) == 0 {
		t.Fatalf("weights len = %d, want %d", len(p.Weights), len(policies.DefaultWeights))
	}
	for name, w := range policies.DefaultWeights {
		if w != 1.0 {
			t.Fatalf("DefaultWeights[%s] = %v, want 1", name, w)
		}
		if got := p.Weights[name]; got != 1.0 {
			t.Fatalf("p.Weights[%s] = %v, want 1", name, got)
		}
	}
}

func TestDefaultReturnsIndependentMaps(t *testing.T) {
	p1 := policies.Default()
	p1.Weights["ua.automation"] = 5
	p2 := policies.Default()
	if p2.Weights["ua.automation"] != 1 {
		t.Fatalf("Default() shared weights map: got %v", p2.Weights["ua.automation"])
	}
	if policies.DefaultWeights["ua.automation"] != 1 {
		t.Fatalf("DefaultWeights mutated: %v", policies.DefaultWeights["ua.automation"])
	}
}

func TestFromSiteConfigOverrides(t *testing.T) {
	cfg := domain.DefaultSiteConfig().Risk
	cfg.Thresholds = domain.RiskThresholds{PassiveApprove: 5, Monitor: 15, Challenge: 35, Strong: 60}
	cfg.Collectors = domain.RiskCollectors{UserAgent: true, Headers: true}
	cfg.WeightOverrides = map[string]float64{
		"ua.http_library": 0.5,
		"custom.signal":   3,
	}

	p := policies.FromSiteConfig(cfg)
	if p.Thresholds != cfg.Thresholds {
		t.Fatalf("thresholds = %+v, want %+v", p.Thresholds, cfg.Thresholds)
	}
	if p.Collectors != cfg.Collectors {
		t.Fatalf("collectors = %+v, want %+v", p.Collectors, cfg.Collectors)
	}
	if p.Weights["ua.http_library"] != 0.5 {
		t.Fatalf("override not applied: %v", p.Weights["ua.http_library"])
	}
	if p.Weights["custom.signal"] != 3 {
		t.Fatalf("unknown signal override not added: %v", p.Weights["custom.signal"])
	}
	if p.Weights["ua.automation"] != 1 {
		t.Fatalf("non-overridden weight = %v, want 1", p.Weights["ua.automation"])
	}
	if p.Baseline != 0 || p.MinScore != 0 || p.MaxScore != 100 {
		t.Fatalf("bounds not defaulted: %+v", p)
	}

	// Mutating the source map or the policy weights must not alias.
	cfg.WeightOverrides["ua.http_library"] = 9
	if p.Weights["ua.http_library"] != 0.5 {
		t.Fatalf("policy aliases site weight overrides")
	}
	if policies.DefaultWeights["ua.http_library"] != 1 {
		t.Fatalf("DefaultWeights mutated")
	}
}
