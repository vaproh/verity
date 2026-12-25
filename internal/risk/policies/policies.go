// Package policies holds risk scoring policy configuration and defaults.
package policies

import "github.com/vaproh/verity/internal/domain"

// Policy is the resolved, immutable configuration for one risk evaluation.
type Policy struct {
	Thresholds domain.RiskThresholds
	Collectors domain.RiskCollectors
	Weights    map[string]float64
	Baseline   int
	MinScore   int
	MaxScore   int
}

// DefaultWeights maps every known signal name to its default multiplier of 1.0.
// It can be used as a reference; Default and FromSiteConfig return copies.
var DefaultWeights = map[string]float64{
	"ua.present":                1,
	"ua.automation":             1,
	"ua.http_library":           1,
	"ua.crawler":                1,
	"ua.browser":                1,
	"ua.os":                     1,
	"ua.consistency":            1,
	"headers.accept":            1,
	"headers.accept_language":   1,
	"headers.accept_encoding":   1,
	"headers.sec_fetch":         1,
	"headers.sec_ch_ua":         1,
	"headers.consistency":       1,
	"browser.report":            1,
	"browser.capabilities":      1,
	"browser.init":              1,
	"session.token":             1,
	"session.cookie":            1,
	"session.ua":                1,
	"session.history":           1,
	"behavior.challenge_rate":   1,
	"behavior.request_rate":     1,
	"behavior.failure_rate":     1,
	"behavior.token_reuse":      1,
	"behavior.fast_completion":  1,
	"behavior.session_mismatch": 1,
	"behavior.endpoint_abuse":   1,
	"network.reputation":        1,
	"network.hosting":           1,
	"network.vpn_proxy":         1,
}

func cloneWeights(src map[string]float64) map[string]float64 {
	out := make(map[string]float64, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// Default returns the default policy using the default site risk configuration.
func Default() Policy {
	rc := domain.DefaultSiteConfig().Risk
	return Policy{
		Thresholds: rc.Thresholds,
		Collectors: rc.Collectors,
		Weights:    cloneWeights(DefaultWeights),
		Baseline:   0,
		MinScore:   0,
		MaxScore:   100,
	}
}

// FromSiteConfig builds a policy from a site's risk config, starting from
// Default and merging the site's thresholds, collectors and weight overrides.
func FromSiteConfig(r domain.RiskConfig) Policy {
	p := Default()
	p.Thresholds = r.Thresholds
	p.Collectors = r.Collectors
	for name, w := range r.WeightOverrides {
		p.Weights[name] = w
	}
	return p
}
