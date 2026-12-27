// Package policy implements an ordered first-match policy rules engine for
// Verity v3. Policies are plain data, expressions use a small built-in subset
// (no external dependencies), and evaluation is deterministic.
package policy

import "time"

const currentVersion = 1

// Limits caps how often a limited client may pass.
type Limits struct {
	PerMinute int `json:"per_minute,omitempty" yaml:"per_minute,omitempty"`
	PerHour   int `json:"per_hour,omitempty" yaml:"per_hour,omitempty"`
	PerDay    int `json:"per_day,omitempty" yaml:"per_day,omitempty"`
}

// Request is the input a policy evaluates against.
type Request struct {
	SiteID           string
	Action           string
	Hostname         string
	Path             string
	Method           string
	UserAgent        string
	Browser          string
	OS               string
	Device           string
	Origin           string
	Language         string
	Country          string
	ASN              string
	Network          string
	IP               string
	TrustState       string // new | verified | trusted
	AgentClass       string // human | search_engine | ai_search | ai_training | browser_automation | scanner | http_library | unknown_agent
	AgentVerified    bool
	Risk             int
	SolveMS          int
	ChallengesPerMin int
	VisitorID        string
	Headers          map[string]string
	Now              time.Time
}

// Rule is one policy rule. Lower Priority values are evaluated first; equal
// priorities keep slice order. Enabled must be true for the rule to run.
type Rule struct {
	ID                string `json:"id" yaml:"id"`
	Description       string `json:"description,omitempty" yaml:"description,omitempty"`
	Priority          int    `json:"priority,omitempty" yaml:"priority,omitempty"`
	Enabled           bool   `json:"enabled" yaml:"enabled"`
	Expression        string `json:"expression" yaml:"expression"`
	Action            string `json:"action" yaml:"action"`
	Weight            int    `json:"weight,omitempty" yaml:"weight,omitempty"`
	ChallengeProvider string `json:"challenge_provider,omitempty" yaml:"challenge_provider,omitempty"`
	Harder            int    `json:"harder,omitempty" yaml:"harder,omitempty"`
	Limits            Limits `json:"limits,omitempty" yaml:"limits,omitempty"`
	Reason            string `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// Policy is a complete ordered rule set.
type Policy struct {
	Version       int                 `json:"version" yaml:"version"`
	DefaultAction string              `json:"default_action" yaml:"default_action"`
	Rules         []Rule              `json:"rules" yaml:"rules"`
	SharedLists   map[string][]string `json:"shared_lists,omitempty" yaml:"shared_lists,omitempty"`
	Weights       map[string]int      `json:"weights,omitempty" yaml:"weights,omitempty"`
}

// Match describes a single rule match.
type Match struct {
	RuleID            string `json:"rule_id"`
	Action            string `json:"action"`
	Reason            string `json:"reason,omitempty"`
	ChallengeProvider string `json:"challenge_provider,omitempty"`
	Harder            int    `json:"harder,omitempty"`
	Weight            int    `json:"weight,omitempty"`
	Limits            Limits `json:"limits,omitempty"`
}

// Decision is the result of evaluating a policy against a request.
type Decision struct {
	Action            string   `json:"action"`
	Matched           bool     `json:"matched"`
	RuleID            string   `json:"rule_id,omitempty"`
	ChallengeProvider string   `json:"challenge_provider,omitempty"`
	Harder            int      `json:"harder,omitempty"`
	Limits            Limits   `json:"limits,omitempty"`
	Trace             []string `json:"trace"`
	Score             int      `json:"score"`
}
