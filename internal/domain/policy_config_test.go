package domain

import (
	"encoding/json"
	"testing"
)

func TestPolicyConfigValidationAndMerge(t *testing.T) {
	cfg := DefaultSiteConfig()
	cfg.Policies = PolicyConfig{Version: 1, DefaultAction: "allow", Rules: []PolicyRule{
		{ID: "block-scripts", Enabled: true, Expression: `req.agent_class == "http_library"`, Action: "block", Reason: "scripts"},
	}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid policy rejected: %v", err)
	}
	// Invalid expression is caught through policy.Validate.
	bad := cfg
	bad.Policies.Rules = []PolicyRule{{ID: "bad", Enabled: true, Expression: `req.nope == 1`, Action: "block"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("unknown field expression accepted")
	}
	bad = cfg
	bad.Policies.Rules = []PolicyRule{{ID: "bad-action", Enabled: true, Expression: `true`, Action: "destroy"}}
	if err := bad.Validate(); err == nil {
		t.Fatal("invalid action accepted")
	}
	bad = cfg
	bad.Policies = PolicyConfig{Version: 9, DefaultAction: "allow"}
	if err := bad.Validate(); err == nil {
		t.Fatal("unsupported policy version accepted")
	}
	// MergeConfig accepts a policies patch and keeps defaults elsewhere.
	patch, _ := json.Marshal(map[string]any{"policies": cfg.Policies})
	merged, err := MergeConfig(DefaultSiteConfig(), patch)
	if err != nil {
		t.Fatalf("merge policies patch: %v", err)
	}
	if len(merged.Policies.Rules) != 1 || merged.Policies.Rules[0].ID != "block-scripts" || merged.Widget.Theme != "auto" {
		t.Fatalf("merged policy not applied: %+v", merged.Policies)
	}
}
