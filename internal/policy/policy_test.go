package policy

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestDefaultPolicyValid(t *testing.T) {
	p := DefaultPolicy()
	if err := Validate(p); err != nil {
		t.Fatalf("DefaultPolicy invalid: %v", err)
	}
	if p.Version != 1 {
		t.Fatalf("Version = %d, want 1", p.Version)
	}
	if p.DefaultAction != "challenge" {
		t.Fatalf("DefaultAction = %q, want challenge", p.DefaultAction)
	}
	for i, r := range p.Rules {
		if !r.Enabled {
			t.Fatalf("rule %d (%s) is disabled", i, r.ID)
		}
	}
}

func TestDefaultPolicyDecisions(t *testing.T) {
	p := DefaultPolicy()
	tests := []struct {
		name       string
		mutate     func(*Request)
		wantAction string
		wantMatch  bool
		wantRule   string
		wantProv   string
		wantLimits Limits
	}{
		{
			name:       "ai_training_blocked",
			mutate:     func(r *Request) { r.AgentClass = "ai_training" },
			wantAction: "block",
			wantMatch:  true,
			wantRule:   "block-ai-training",
		},
		{
			name:       "ai_training_high_risk_still_blocked",
			mutate:     func(r *Request) { r.AgentClass = "ai_training"; r.Risk = 95 },
			wantAction: "block",
			wantMatch:  true,
			wantRule:   "block-ai-training",
		},
		{
			name:       "scanner_challenged",
			mutate:     func(r *Request) { r.AgentClass = "scanner" },
			wantAction: "challenge",
			wantMatch:  true,
			wantRule:   "challenge-scanner",
			wantProv:   "auto",
		},
		{
			name:       "scanner_high_risk_still_challenged",
			mutate:     func(r *Request) { r.AgentClass = "scanner"; r.Risk = 95 },
			wantAction: "challenge",
			wantMatch:  true,
			wantRule:   "challenge-scanner",
			wantProv:   "auto",
		},
		{
			name:       "http_library_challenged",
			mutate:     func(r *Request) { r.AgentClass = "http_library" },
			wantAction: "challenge",
			wantMatch:  true,
			wantRule:   "challenge-http-library",
			wantProv:   "auto",
		},
		{
			name:       "unverified_search_engine_challenged",
			mutate:     func(r *Request) { r.AgentClass = "search_engine"; r.AgentVerified = false },
			wantAction: "challenge",
			wantMatch:  true,
			wantRule:   "challenge-unverified-crawler",
			wantProv:   "auto",
		},
		{
			name:       "unverified_ai_search_challenged",
			mutate:     func(r *Request) { r.AgentClass = "ai_search"; r.AgentVerified = false },
			wantAction: "challenge",
			wantMatch:  true,
			wantRule:   "challenge-unverified-crawler",
			wantProv:   "auto",
		},
		{
			name:       "verified_search_engine_limited",
			mutate:     func(r *Request) { r.AgentClass = "search_engine"; r.AgentVerified = true },
			wantAction: "limited",
			wantMatch:  true,
			wantRule:   "limited-verified-crawler",
			wantLimits: Limits{PerMinute: 60, PerHour: 1200, PerDay: 20000},
		},
		{
			name:       "verified_ai_search_limited",
			mutate:     func(r *Request) { r.AgentClass = "ai_search"; r.AgentVerified = true },
			wantAction: "limited",
			wantMatch:  true,
			wantRule:   "limited-verified-crawler",
			wantLimits: Limits{PerMinute: 60, PerHour: 1200, PerDay: 20000},
		},
		{
			name:       "human_low_risk_allowed",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.Risk = 10 },
			wantAction: "allow",
			wantMatch:  true,
			wantRule:   "allow-human",
		},
		{
			name:       "human_risk_49_allowed",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.Risk = 49 },
			wantAction: "allow",
			wantMatch:  true,
			wantRule:   "allow-human",
		},
		{
			name:       "human_trusted_allowed",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.TrustState = "trusted"; r.Risk = 0 },
			wantAction: "allow",
			wantMatch:  true,
			wantRule:   "allow-human",
		},
		{
			name:       "human_risk_50_default_challenge",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.Risk = 50 },
			wantAction: "challenge",
			wantMatch:  false,
			wantProv:   "auto",
		},
		{
			name:       "human_risk_69_default_challenge",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.Risk = 69 },
			wantAction: "challenge",
			wantMatch:  false,
			wantProv:   "auto",
		},
		{
			name:       "human_risk_70_flagged",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.Risk = 70 },
			wantAction: "flag",
			wantMatch:  true,
			wantRule:   "flag-high-risk",
		},
		{
			name:       "human_risk_95_flagged",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.Risk = 95 },
			wantAction: "flag",
			wantMatch:  true,
			wantRule:   "flag-high-risk",
		},
		{
			name:       "unknown_agent_default_challenge",
			mutate:     func(r *Request) { r.AgentClass = "unknown_agent"; r.Risk = 0 },
			wantAction: "challenge",
			wantMatch:  false,
			wantProv:   "auto",
		},
		{
			name:       "browser_automation_default_challenge",
			mutate:     func(r *Request) { r.AgentClass = "browser_automation"; r.Risk = 0 },
			wantAction: "challenge",
			wantMatch:  false,
			wantProv:   "auto",
		},
		{
			name:       "browser_automation_high_risk_flagged",
			mutate:     func(r *Request) { r.AgentClass = "browser_automation"; r.Risk = 75 },
			wantAction: "flag",
			wantMatch:  true,
			wantRule:   "flag-high-risk",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := sampleRequest()
			if tc.mutate != nil {
				tc.mutate(&req)
			}
			d := Evaluate(req, p)
			if d.Action != tc.wantAction {
				t.Fatalf("Action = %q, want %q (trace=%v)", d.Action, tc.wantAction, d.Trace)
			}
			if d.Matched != tc.wantMatch {
				t.Fatalf("Matched = %v, want %v (trace=%v)", d.Matched, tc.wantMatch, d.Trace)
			}
			if d.RuleID != tc.wantRule {
				t.Fatalf("RuleID = %q, want %q", d.RuleID, tc.wantRule)
			}
			if d.ChallengeProvider != tc.wantProv {
				t.Fatalf("ChallengeProvider = %q, want %q", d.ChallengeProvider, tc.wantProv)
			}
			if d.Limits != tc.wantLimits {
				t.Fatalf("Limits = %+v, want %+v", d.Limits, tc.wantLimits)
			}
			if d.Harder != 0 {
				t.Fatalf("Harder = %d, want 0", d.Harder)
			}
			if d.Score != 0 {
				t.Fatalf("Score = %d, want 0", d.Score)
			}
			if len(d.Trace) == 0 {
				t.Fatal("Trace is empty")
			}
		})
	}
}

func TestPresets(t *testing.T) {
	names := []string{"balanced", "strict", "privacy", "permissive"}
	for _, name := range names {
		p, err := Preset(name)
		if err != nil {
			t.Fatalf("Preset(%q) error: %v", name, err)
		}
		if err := Validate(p); err != nil {
			t.Fatalf("Preset(%q) invalid: %v", name, err)
		}
	}
	balanced, err := Preset("  BALANCED ")
	if err != nil {
		t.Fatalf("Preset case-insensitive error: %v", err)
	}
	if !reflect.DeepEqual(balanced, DefaultPolicy()) {
		t.Fatal("balanced preset differs from DefaultPolicy")
	}
	for _, bad := range []string{"", "unknown", "balanced2", "default"} {
		if _, err := Preset(bad); !errors.Is(err, ErrUnknownPreset) {
			t.Fatalf("Preset(%q) error = %v, want ErrUnknownPreset", bad, err)
		}
	}
	// Each call returns independent data.
	p1, _ := Preset("balanced")
	p1.Rules[0].Action = "allow"
	p2, _ := Preset("balanced")
	if p2.Rules[0].Action != "block" {
		t.Fatal("Preset returned shared mutable rule data")
	}
	p3 := DefaultPolicy()
	p3.Rules[0].ID = "changed"
	p4 := DefaultPolicy()
	if p4.Rules[0].ID != "block-ai-training" {
		t.Fatal("DefaultPolicy returned shared mutable rule data")
	}
}

func TestStrictPresetDecisions(t *testing.T) {
	p, err := Preset("strict")
	if err != nil {
		t.Fatalf("Preset(strict) error: %v", err)
	}
	tests := []struct {
		name       string
		mutate     func(*Request)
		wantAction string
		wantMatch  bool
		wantRule   string
		wantProv   string
		wantHarder int
		wantLimits Limits
	}{
		{
			name:       "ai_training_blocked",
			mutate:     func(r *Request) { r.AgentClass = "ai_training"; r.Risk = 99 },
			wantAction: "block",
			wantMatch:  true,
			wantRule:   "block-ai-training",
		},
		{
			name:       "scanner_blocked",
			mutate:     func(r *Request) { r.AgentClass = "scanner"; r.Risk = 99 },
			wantAction: "block",
			wantMatch:  true,
			wantRule:   "block-scanner",
		},
		{
			name:       "human_low_risk_allowed",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.Risk = 10 },
			wantAction: "allow",
			wantMatch:  true,
			wantRule:   "allow-human",
		},
		{
			name:       "human_risk_50_challenged",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.Risk = 50 },
			wantAction: "challenge",
			wantMatch:  false,
			wantProv:   "auto",
		},
		{
			name:       "human_risk_95_default_challenged",
			mutate:     func(r *Request) { r.AgentClass = "human"; r.Risk = 95 },
			wantAction: "challenge",
			wantMatch:  false,
			wantProv:   "auto",
		},
		{
			name:       "verified_crawler_limited",
			mutate:     func(r *Request) { r.AgentClass = "search_engine"; r.AgentVerified = true },
			wantAction: "limited",
			wantMatch:  true,
			wantRule:   "limited-verified-crawler",
			wantLimits: Limits{PerMinute: 30, PerHour: 600, PerDay: 10000},
		},
		{
			name:       "unverified_crawler_challenged_harder",
			mutate:     func(r *Request) { r.AgentClass = "search_engine"; r.AgentVerified = false },
			wantAction: "challenge",
			wantMatch:  true,
			wantRule:   "challenge-unverified",
			wantProv:   "auto",
			wantHarder: 1,
		},
		{
			name:       "unverified_browser_automation_challenged_harder",
			mutate:     func(r *Request) { r.AgentClass = "browser_automation"; r.AgentVerified = false },
			wantAction: "challenge",
			wantMatch:  true,
			wantRule:   "challenge-unverified",
			wantProv:   "auto",
			wantHarder: 1,
		},
		{
			name:       "verified_browser_automation_default_challenge",
			mutate:     func(r *Request) { r.AgentClass = "browser_automation"; r.AgentVerified = true },
			wantAction: "challenge",
			wantMatch:  false,
			wantProv:   "auto",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := sampleRequest()
			if tc.mutate != nil {
				tc.mutate(&req)
			}
			d := Evaluate(req, p)
			if d.Action != tc.wantAction || d.Matched != tc.wantMatch || d.RuleID != tc.wantRule ||
				d.ChallengeProvider != tc.wantProv || d.Harder != tc.wantHarder || d.Limits != tc.wantLimits {
				t.Fatalf("Decision = %+v, want action=%q matched=%v rule=%q provider=%q harder=%d limits=%+v",
					d, tc.wantAction, tc.wantMatch, tc.wantRule, tc.wantProv, tc.wantHarder, tc.wantLimits)
			}
		})
	}
}

func TestPrivacyPresetAvoidsGeoScores(t *testing.T) {
	p, err := Preset("privacy")
	if err != nil {
		t.Fatalf("Preset(privacy) error: %v", err)
	}
	for _, r := range p.Rules {
		lower := strings.ToLower(r.Expression)
		for _, banned := range []string{"country", "asn", "req.ip", "network", "in_list", "cidr"} {
			if strings.Contains(lower, banned) {
				t.Fatalf("rule %q uses %q in privacy preset: %s", r.ID, banned, r.Expression)
			}
		}
	}
	if len(p.SharedLists) != 0 {
		t.Fatalf("privacy preset has shared lists: %v", p.SharedLists)
	}
	req := sampleRequest()
	req.AgentClass = "human"
	req.Risk = 10
	if d := Evaluate(req, p); d.Action != "allow" || !d.Matched {
		t.Fatalf("privacy human low risk decision = %+v, want allow", d)
	}
	req.Risk = 79
	if d := Evaluate(req, p); d.Action != "challenge" || d.Matched {
		t.Fatalf("privacy human risk 79 decision = %+v, want default challenge", d)
	}
	req.Risk = 80
	if d := Evaluate(req, p); d.Action != "flag" || d.RuleID != "flag-high-risk" {
		t.Fatalf("privacy human risk 80 decision = %+v, want flag", d)
	}
}

func TestPermissivePreset(t *testing.T) {
	p, err := Preset("permissive")
	if err != nil {
		t.Fatalf("Preset(permissive) error: %v", err)
	}
	if p.DefaultAction != "allow" || len(p.Rules) != 0 {
		t.Fatalf("permissive policy = %+v, want default allow with no rules", p)
	}
	req := sampleRequest()
	req.AgentClass = "ai_training"
	req.Risk = 100
	d := Evaluate(req, p)
	if d.Action != "allow" || d.Matched || d.RuleID != "" || d.ChallengeProvider != "" || d.Score != 0 {
		t.Fatalf("Decision = %+v, want default allow", d)
	}
	if len(d.Trace) != 1 || d.Trace[0] != "default: allow" {
		t.Fatalf("Trace = %v, want [default: allow]", d.Trace)
	}
}

func TestRulePriorityAndSliceOrder(t *testing.T) {
	p := Policy{
		Version:       1,
		DefaultAction: "block",
		Rules: []Rule{
			{ID: "late-allow", Enabled: true, Priority: 10, Expression: "true", Action: "allow"},
			{ID: "early-block", Enabled: true, Priority: 1, Expression: "true", Action: "block"},
		},
	}
	before := append([]Rule(nil), p.Rules...)
	d := Evaluate(sampleRequest(), p)
	if d.RuleID != "early-block" || d.Action != "block" {
		t.Fatalf("Decision = %+v, want early-block/block (lower priority first)", d)
	}
	if len(d.Trace) != 1 || !strings.Contains(d.Trace[0], "early-block") {
		t.Fatalf("Trace = %v, want early-block matched first", d.Trace)
	}
	if !reflect.DeepEqual(before, p.Rules) {
		t.Fatal("Evaluate mutated the policy rule slice order")
	}
}

func TestRuleOrderTiesAndNegativePriority(t *testing.T) {
	p := Policy{
		Version:       1,
		DefaultAction: "block",
		Rules: []Rule{
			{ID: "first-allow", Enabled: true, Expression: "true", Action: "allow"},
			{ID: "second-block", Enabled: true, Expression: "true", Action: "block"},
		},
	}
	if d := Evaluate(sampleRequest(), p); d.RuleID != "first-allow" || d.Action != "allow" {
		t.Fatalf("equal priority should keep slice order, got %+v", d)
	}
	p.Rules = append(p.Rules, Rule{ID: "negative-flag", Enabled: true, Priority: -5, Expression: "true", Action: "flag"})
	if d := Evaluate(sampleRequest(), p); d.RuleID != "negative-flag" || d.Action != "flag" {
		t.Fatalf("negative priority should run first, got %+v", d)
	}
}

func TestDisabledRulesSkipped(t *testing.T) {
	p := Policy{
		Version:       1,
		DefaultAction: "allow",
		Rules: []Rule{
			{ID: "disabled-block", Enabled: false, Priority: -10, Expression: "true", Action: "block"},
			{ID: "disabled-invalid", Enabled: false, Priority: -9, Expression: "nope(", Action: "block"},
			{ID: "disabled-weigh", Enabled: false, Priority: -8, Expression: "true", Action: "weigh", Weight: 50},
			{ID: "enabled-allow", Enabled: true, Expression: "true", Action: "allow"},
		},
	}
	d := Evaluate(sampleRequest(), p)
	if d.RuleID != "enabled-allow" || d.Action != "allow" || d.Score != 0 {
		t.Fatalf("Decision = %+v, want enabled-allow with score 0", d)
	}
	if len(d.Trace) != 4 {
		t.Fatalf("Trace = %v, want 4 entries", d.Trace)
	}
	for i := 0; i < 3; i++ {
		if !strings.Contains(d.Trace[i], "disabled") {
			t.Fatalf("Trace[%d] = %q, want disabled skip", i, d.Trace[i])
		}
	}
}

func TestWeighRules(t *testing.T) {
	p := Policy{
		Version:       1,
		DefaultAction: "flag",
		Weights:       map[string]int{"w-from-map": 5},
		Rules: []Rule{
			{ID: "w-explicit", Enabled: true, Expression: `req.agent_class == "human"`, Action: "weigh", Weight: 10},
			{ID: "w-from-map", Enabled: true, Expression: `req.risk > 5`, Action: "weigh"},
			{ID: "w-zero", Enabled: true, Expression: "true", Action: "weigh"},
			{ID: "w-no-match", Enabled: true, Expression: `req.risk > 100`, Action: "weigh", Weight: 100},
			{ID: "allow-human", Enabled: true, Expression: `req.agent_class == "human"`, Action: "allow", Weight: 7},
			{ID: "w-after-winner", Enabled: true, Expression: "true", Action: "weigh", Weight: 50},
		},
	}
	d := Evaluate(sampleRequest(), p)
	if d.Action != "allow" || !d.Matched || d.RuleID != "allow-human" {
		t.Fatalf("Decision = %+v, want allow-human", d)
	}
	if d.Score != 15 {
		t.Fatalf("Score = %d, want 15 (10 + 5 + 0)", d.Score)
	}
	joined := strings.Join(d.Trace, "\n")
	if !strings.Contains(joined, "weigh w-explicit: +10") || !strings.Contains(joined, "weigh w-from-map: +5") {
		t.Fatalf("Trace missing weigh entries:\n%s", joined)
	}
	if strings.Contains(joined, "w-after-winner") {
		t.Fatalf("weigh rule after winner was evaluated:\n%s", joined)
	}

	// Explicit weight overrides the named weight map.
	p2 := Policy{
		Version:       1,
		DefaultAction: "allow",
		Weights:       map[string]int{"r": 5},
		Rules: []Rule{
			{ID: "r", Enabled: true, Expression: "true", Action: "weigh", Weight: 3},
		},
	}
	d2 := Evaluate(sampleRequest(), p2)
	if d2.Action != "allow" || d2.Matched || d2.Score != 3 {
		t.Fatalf("Decision = %+v, want default allow with score 3", d2)
	}
	if len(d2.Trace) < 2 || d2.Trace[len(d2.Trace)-1] != "default: allow" {
		t.Fatalf("Trace = %v, want trailing default: allow", d2.Trace)
	}

	// Weigh rules earlier by priority can contribute before a lower-priority winner.
	p3 := Policy{
		Version:       1,
		DefaultAction: "block",
		Rules: []Rule{
			{ID: "winner", Priority: 5, Enabled: true, Expression: "true", Action: "challenge"},
			{ID: "early-weigh", Priority: -1, Enabled: true, Expression: "true", Action: "weigh", Weight: 8},
		},
	}
	d3 := Evaluate(sampleRequest(), p3)
	if d3.Action != "challenge" || d3.RuleID != "winner" || d3.Score != 8 || d3.ChallengeProvider != "auto" {
		t.Fatalf("Decision = %+v, want challenge winner with score 8 and auto provider", d3)
	}
}

func TestActionMappingAndProviders(t *testing.T) {
	tests := []struct {
		name       string
		rule       Rule
		wantAction string
		wantProv   string
		wantHarder int
		wantLimits Limits
	}{
		{
			name:       "allow",
			rule:       Rule{ID: "r", Enabled: true, Expression: "true", Action: "allow"},
			wantAction: "allow",
		},
		{
			name:       "challenge_default_provider_auto",
			rule:       Rule{ID: "r", Enabled: true, Expression: "true", Action: "challenge"},
			wantAction: "challenge",
			wantProv:   "auto",
		},
		{
			name:       "challenge_explicit_provider",
			rule:       Rule{ID: "r", Enabled: true, Expression: "true", Action: "challenge", ChallengeProvider: "pow"},
			wantAction: "challenge",
			wantProv:   "pow",
		},
		{
			name:       "harder_default_provider_auto",
			rule:       Rule{ID: "r", Enabled: true, Expression: "true", Action: "harder", Harder: 2},
			wantAction: "harder",
			wantProv:   "auto",
			wantHarder: 2,
		},
		{
			name:       "harder_explicit_provider",
			rule:       Rule{ID: "r", Enabled: true, Expression: "true", Action: "harder", ChallengeProvider: "image", Harder: 4},
			wantAction: "harder",
			wantProv:   "image",
			wantHarder: 4,
		},
		{
			name:       "limited_limits",
			rule:       Rule{ID: "r", Enabled: true, Expression: "true", Action: "limited", Limits: Limits{PerMinute: 5, PerHour: 50, PerDay: 500}},
			wantAction: "limited",
			wantLimits: Limits{PerMinute: 5, PerHour: 50, PerDay: 500},
		},
		{
			name:       "maze",
			rule:       Rule{ID: "r", Enabled: true, Expression: "true", Action: "maze"},
			wantAction: "maze",
		},
		{
			name:       "block",
			rule:       Rule{ID: "r", Enabled: true, Expression: "true", Action: "block"},
			wantAction: "block",
		},
		{
			name:       "flag",
			rule:       Rule{ID: "r", Enabled: true, Expression: "true", Action: "flag"},
			wantAction: "flag",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{Version: 1, DefaultAction: "allow", Rules: []Rule{tc.rule}}
			d := Evaluate(sampleRequest(), p)
			if !d.Matched || d.RuleID != "r" || d.Action != tc.wantAction ||
				d.ChallengeProvider != tc.wantProv || d.Harder != tc.wantHarder || d.Limits != tc.wantLimits {
				t.Fatalf("Decision = %+v, want action=%q provider=%q harder=%d limits=%+v",
					d, tc.wantAction, tc.wantProv, tc.wantHarder, tc.wantLimits)
			}
			if len(d.Trace) == 0 || !strings.Contains(d.Trace[len(d.Trace)-1], "match r:") {
				t.Fatalf("Trace = %v, want trailing match r entry", d.Trace)
			}
		})
	}
}

func TestDefaultActionsAndFallback(t *testing.T) {
	tests := []struct {
		name       string
		defaultAct string
		wantAction string
		wantProv   string
	}{
		{name: "allow", defaultAct: "allow", wantAction: "allow"},
		{name: "challenge", defaultAct: "challenge", wantAction: "challenge", wantProv: "auto"},
		{name: "block", defaultAct: "block", wantAction: "block"},
		{name: "flag", defaultAct: "flag", wantAction: "flag"},
		{name: "invalid_falls_back_to_challenge", defaultAct: "explode", wantAction: "challenge", wantProv: "auto"},
		{name: "empty_falls_back_to_challenge", defaultAct: "", wantAction: "challenge", wantProv: "auto"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := Policy{Version: 1, DefaultAction: tc.defaultAct}
			d := Evaluate(sampleRequest(), p)
			if d.Action != tc.wantAction || d.Matched || d.RuleID != "" || d.ChallengeProvider != tc.wantProv {
				t.Fatalf("Decision = %+v, want default action=%q provider=%q", d, tc.wantAction, tc.wantProv)
			}
			if d.Harder != 0 || d.Limits != (Limits{}) || d.Score != 0 {
				t.Fatalf("Decision = %+v, want zero harder/limits/score", d)
			}
			if len(d.Trace) != 1 || !strings.Contains(d.Trace[0], "default: "+tc.wantAction) {
				t.Fatalf("Trace = %v, want default: %s", d.Trace, tc.wantAction)
			}
		})
	}
}

func TestEvaluateInvalidRulesAreSkipped(t *testing.T) {
	p := Policy{
		Version:       1,
		DefaultAction: "challenge",
		Rules: []Rule{
			{ID: "bad-field", Enabled: true, Expression: "req.nope == 1", Action: "block"},
			{ID: "bad-list", Enabled: true, Expression: `in_list(req.ua, "missing")`, Action: "block"},
			{ID: "bad-action", Enabled: true, Expression: "true", Action: "explode"},
			{ID: "empty-action", Enabled: true, Expression: "true", Action: ""},
			{ID: "bad-regex", Enabled: true, Expression: `req.ua.matches("(")`, Action: "block"},
			{ID: "good-allow", Enabled: true, Expression: "true", Action: "allow"},
		},
	}
	d := Evaluate(sampleRequest(), p)
	if !d.Matched || d.RuleID != "good-allow" || d.Action != "allow" || d.Score != 0 {
		t.Fatalf("Decision = %+v, want good-allow", d)
	}
	if len(d.Trace) != 6 {
		t.Fatalf("Trace length = %d (%v), want 6", len(d.Trace), d.Trace)
	}
	for _, prefix := range []string{"bad-field", "bad-list", "bad-action", "empty-action", "bad-regex"} {
		found := false
		for _, entry := range d.Trace[:5] {
			if strings.Contains(entry, prefix) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("Trace missing skip entry for %s: %v", prefix, d.Trace)
		}
	}
}

func TestEvaluateUsesSharedListsAndRegex(t *testing.T) {
	p := Policy{
		Version:       1,
		DefaultAction: "block",
		SharedLists: map[string][]string{
			"bots": {"curl/", "python-requests"},
		},
		Rules: []Rule{
			{
				ID:         "allow-browser",
				Enabled:    true,
				Expression: `!in_list(req.ua, "bots") && req.path.matches("^/api/[a-z]+$")`,
				Action:     "allow",
			},
			{
				ID:         "block-bot",
				Enabled:    true,
				Expression: `in_list(req.ua, "bots")`,
				Action:     "block",
			},
		},
	}
	if err := Validate(p); err != nil {
		t.Fatalf("policy invalid: %v", err)
	}
	req := sampleRequest()
	req.Path = "/api/users"
	d := Evaluate(req, p)
	if d.Action != "allow" || d.RuleID != "allow-browser" {
		t.Fatalf("Decision = %+v, want allow-browser", d)
	}
	req.UserAgent = "CURL/8.0"
	d = Evaluate(req, p)
	if d.Action != "block" || d.RuleID != "block-bot" {
		t.Fatalf("Decision = %+v, want block-bot", d)
	}
}

func TestEvaluateConcurrently(t *testing.T) {
	p := DefaultPolicy()
	req := sampleRequest()
	want := Evaluate(req, p)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				got := Evaluate(req, p)
				if got.Action != want.Action || got.RuleID != want.RuleID || !reflect.DeepEqual(got.Trace, want.Trace) {
					t.Errorf("concurrent Evaluate = %+v, want %+v", got, want)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestValidate(t *testing.T) {
	mutate := func(f func(*Policy)) func() Policy {
		return func() Policy {
			p := DefaultPolicy()
			f(&p)
			return p
		}
	}
	valid := []struct {
		name string
		make func() Policy
	}{
		{
			name: "minimal_version_1",
			make: func() Policy { return Policy{Version: 1, DefaultAction: "allow"} },
		},
		{
			name: "minimal_version_0",
			make: func() Policy { return Policy{DefaultAction: "block"} },
		},
		{
			name: "all_action_fields",
			make: func() Policy {
				return Policy{
					Version:       1,
					DefaultAction: "flag",
					SharedLists:   map[string][]string{"list": {"Foo", "10.0.0.0/8"}},
					Rules: []Rule{
						{
							ID:                "r",
							Description:       "all fields",
							Priority:          3,
							Enabled:           true,
							Expression:        `in_list(req.ua, "list") && cidr(req.ip, "10.0.0.0/8") && req.user_agent.matches("(?i)foo") && req.risk > 5`,
							Action:            "challenge",
							Weight:            4,
							ChallengeProvider: "image",
							Harder:            4,
							Limits:            Limits{PerMinute: 60, PerHour: 3600, PerDay: 86400},
							Reason:            "example",
						},
					},
				}
			},
		},
		{
			name: "disabled_rules_validated_but_still_valid",
			make: mutate(func(p *Policy) {
				p.Rules[0].Enabled = false
			}),
		},
		{
			name: "limits_minute_only",
			make: mutate(func(p *Policy) {
				p.Rules[0].Action = "limited"
				p.Rules[0].Limits = Limits{PerMinute: 5}
			}),
		},
		{
			name: "limits_zero",
			make: mutate(func(p *Policy) {
				p.Rules[0].Limits = Limits{}
			}),
		},
		{
			name: "weigh_rule_without_weight",
			make: mutate(func(p *Policy) {
				p.Rules[0].Action = "weigh"
				p.Rules[0].Weight = 0
			}),
		},
	}
	for _, tc := range valid {
		t.Run("valid_"+tc.name, func(t *testing.T) {
			if err := Validate(tc.make()); err != nil {
				t.Fatalf("Validate() error: %v", err)
			}
		})
	}

	invalid := []struct {
		name       string
		make       func() Policy
		wantSubstr string
	}{
		{
			name:       "version_future",
			make:       mutate(func(p *Policy) { p.Version = 2 }),
			wantSubstr: "unsupported policy version",
		},
		{
			name:       "version_negative",
			make:       mutate(func(p *Policy) { p.Version = -1 }),
			wantSubstr: "unsupported policy version",
		},
		{
			name:       "default_action_empty",
			make:       mutate(func(p *Policy) { p.DefaultAction = "" }),
			wantSubstr: "invalid default_action",
		},
		{
			name:       "default_action_weigh",
			make:       mutate(func(p *Policy) { p.DefaultAction = "weigh" }),
			wantSubstr: "invalid default_action",
		},
		{
			name:       "default_action_maze",
			make:       mutate(func(p *Policy) { p.DefaultAction = "maze" }),
			wantSubstr: "invalid default_action",
		},
		{
			name:       "shared_list_empty_name",
			make:       mutate(func(p *Policy) { p.SharedLists = map[string][]string{"": {"x"}} }),
			wantSubstr: "shared list name",
		},
		{
			name:       "shared_list_blank_name",
			make:       mutate(func(p *Policy) { p.SharedLists = map[string][]string{"  ": {"x"}} }),
			wantSubstr: "shared list name",
		},
		{
			name:       "shared_list_empty_entry",
			make:       mutate(func(p *Policy) { p.SharedLists = map[string][]string{"x": {"ok", ""}} }),
			wantSubstr: "must not be empty",
		},
		{
			name:       "rule_id_empty",
			make:       mutate(func(p *Policy) { p.Rules[0].ID = "" }),
			wantSubstr: "id must not be empty",
		},
		{
			name:       "rule_id_blank",
			make:       mutate(func(p *Policy) { p.Rules[0].ID = "   " }),
			wantSubstr: "id must not be empty",
		},
		{
			name:       "rule_id_duplicate",
			make:       mutate(func(p *Policy) { p.Rules[1].ID = p.Rules[0].ID }),
			wantSubstr: "duplicate id",
		},
		{
			name: "rule_id_duplicate_disabled",
			make: mutate(func(p *Policy) {
				p.Rules[0].Enabled = false
				p.Rules[1].ID = p.Rules[0].ID
			}),
			wantSubstr: "duplicate id",
		},
		{
			name:       "rule_action_invalid",
			make:       mutate(func(p *Policy) { p.Rules[0].Action = "explode" }),
			wantSubstr: "invalid action",
		},
		{
			name:       "rule_action_empty",
			make:       mutate(func(p *Policy) { p.Rules[0].Action = "" }),
			wantSubstr: "invalid action",
		},
		{
			name:       "provider_invalid",
			make:       mutate(func(p *Policy) { p.Rules[0].ChallengeProvider = "magic" }),
			wantSubstr: "invalid challenge_provider",
		},
		{
			name:       "harder_negative",
			make:       mutate(func(p *Policy) { p.Rules[0].Harder = -1 }),
			wantSubstr: "harder must be between 0 and 4",
		},
		{
			name:       "harder_too_high",
			make:       mutate(func(p *Policy) { p.Rules[0].Harder = 5 }),
			wantSubstr: "harder must be between 0 and 4",
		},
		{
			name:       "limits_negative_minute",
			make:       mutate(func(p *Policy) { p.Rules[0].Limits = Limits{PerMinute: -1} }),
			wantSubstr: "must not be negative",
		},
		{
			name:       "limits_negative_hour",
			make:       mutate(func(p *Policy) { p.Rules[0].Limits = Limits{PerHour: -2} }),
			wantSubstr: "must not be negative",
		},
		{
			name:       "limits_negative_day",
			make:       mutate(func(p *Policy) { p.Rules[0].Limits = Limits{PerDay: -3} }),
			wantSubstr: "must not be negative",
		},
		{
			name:       "limits_minute_over_hour",
			make:       mutate(func(p *Policy) { p.Rules[0].Limits = Limits{PerMinute: 100, PerHour: 99} }),
			wantSubstr: "per_minute must not exceed",
		},
		{
			name:       "limits_hour_over_day",
			make:       mutate(func(p *Policy) { p.Rules[0].Limits = Limits{PerHour: 100, PerDay: 99} }),
			wantSubstr: "per_hour must not exceed",
		},
		{
			name:       "expression_empty",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = "" }),
			wantSubstr: "expression must not be empty",
		},
		{
			name:       "expression_blank",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = " \t " }),
			wantSubstr: "expression must not be empty",
		},
		{
			name:       "expression_too_long",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = "true || " + strings.Repeat("true || ", 200) + "false" }),
			wantSubstr: "exceeds",
		},
		{
			name:       "expression_unknown_field",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = "req.nope == 1" }),
			wantSubstr: "unknown field",
		},
		{
			name:       "expression_unknown_function",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = "nope(req.ip)" }),
			wantSubstr: "unknown function",
		},
		{
			name:       "expression_unknown_method",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = `req.ua.nope("x")` }),
			wantSubstr: "unknown method",
		},
		{
			name:       "expression_type_error",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = `req.risk == "high"` }),
			wantSubstr: "cannot compare",
		},
		{
			name:       "expression_non_boolean",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = `req.risk` }),
			wantSubstr: "boolean",
		},
		{
			name:       "expression_invalid_regex",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = `req.ua.matches("(")` }),
			wantSubstr: "invalid regular expression",
		},
		{
			name: "expression_regex_too_long",
			make: mutate(func(p *Policy) {
				p.Rules[0].Expression = `req.ua.matches("` + strings.Repeat("a", maxRegexLength+1) + `")`
			}),
			wantSubstr: "regular expression exceeds",
		},
		{
			name:       "expression_invalid_cidr",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = `cidr(req.ip, "10.0.0.0/99")` }),
			wantSubstr: "invalid CIDR",
		},
		{
			name:       "expression_missing_shared_list",
			make:       mutate(func(p *Policy) { p.Rules[0].Expression = `in_list(req.ua, "missing")` }),
			wantSubstr: `unknown shared list "missing"`,
		},
		{
			name: "disabled_rule_invalid_expression_rejected",
			make: mutate(func(p *Policy) {
				p.Rules[0].Enabled = false
				p.Rules[0].Expression = "nope("
			}),
			wantSubstr: "invalid expression",
		},
		{
			name: "disabled_rule_invalid_action_rejected",
			make: mutate(func(p *Policy) {
				p.Rules[0].Enabled = false
				p.Rules[0].Action = "explode"
			}),
			wantSubstr: "invalid action",
		},
	}
	for _, tc := range invalid {
		t.Run("invalid_"+tc.name, func(t *testing.T) {
			err := Validate(tc.make())
			if err == nil {
				t.Fatal("Validate() succeeded, want error")
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("Validate() error = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestValidateAllProviderValuesAndActions(t *testing.T) {
	providers := []string{"", "auto", "pow", "image", "text", "arithmetic", "audio"}
	actions := []string{"allow", "challenge", "block", "flag", "harder", "limited", "maze", "weigh"}
	for _, provider := range providers {
		p := Policy{
			Version:       1,
			DefaultAction: "allow",
			Rules: []Rule{
				{ID: "r", Enabled: true, Expression: "true", Action: "challenge", ChallengeProvider: provider},
			},
		}
		if err := Validate(p); err != nil {
			t.Fatalf("provider %q rejected: %v", provider, err)
		}
	}
	for _, action := range actions {
		p := Policy{
			Version:       1,
			DefaultAction: "allow",
			Rules: []Rule{
				{ID: "r", Enabled: true, Expression: "true", Action: action},
			},
		}
		if err := Validate(p); err != nil {
			t.Fatalf("action %q rejected: %v", action, err)
		}
	}
}

func TestPolicyJSONRoundTrip(t *testing.T) {
	p := DefaultPolicy()
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("Marshal error: %v", err)
	}
	var got Policy
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal error: %v", err)
	}
	if err := Validate(got); err != nil {
		t.Fatalf("round-tripped policy invalid: %v", err)
	}
	if !reflect.DeepEqual(p, got) {
		t.Fatalf("round-trip mismatch:\n got %+v\nwant %+v", got, p)
	}
	// A rule without enabled is disabled in JSON, which is a valid policy state.
	raw := []byte(`{"version":1,"default_action":"allow","rules":[{"id":"r","expression":"true","action":"block"}]}`)
	var partial Policy
	if err := json.Unmarshal(raw, &partial); err != nil {
		t.Fatalf("Unmarshal partial error: %v", err)
	}
	if partial.Rules[0].Enabled {
		t.Fatal("rule without enabled should decode as disabled")
	}
	if err := Validate(partial); err != nil {
		t.Fatalf("partial policy invalid: %v", err)
	}
	if d := Evaluate(sampleRequest(), partial); d.Matched || d.Action != "allow" {
		t.Fatalf("disabled decoded rule should not match: %+v", d)
	}
}
