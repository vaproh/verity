package policy

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrUnknownPreset is returned by Preset for an unrecognized preset name.
var ErrUnknownPreset = errors.New("unknown policy preset")

var ruleActions = map[string]bool{
	"allow":     true,
	"challenge": true,
	"block":     true,
	"flag":      true,
	"harder":    true,
	"limited":   true,
	"maze":      true,
	"weigh":     true,
}

var defaultActions = map[string]bool{
	"allow":     true,
	"challenge": true,
	"block":     true,
	"flag":      true,
}

var challengeProviders = map[string]bool{
	"":           true,
	"auto":       true,
	"pow":        true,
	"image":      true,
	"text":       true,
	"arithmetic": true,
	"audio":      true,
}

// DefaultPolicy returns the balanced default policy: it blocks AI training
// crawlers, challenges scanners/HTTP libraries/unverified crawlers, rate-limits
// verified crawlers, allows low-risk humans, flags high server-observed risk,
// and challenges everything else.
func DefaultPolicy() Policy {
	return Policy{
		Version:       currentVersion,
		DefaultAction: "challenge",
		Rules: []Rule{
			{
				ID:          "block-ai-training",
				Description: "AI training crawlers are not permitted",
				Enabled:     true,
				Expression:  `req.agent_class == "ai_training"`,
				Action:      "block",
				Reason:      "AI training agent",
			},
			{
				ID:                "challenge-scanner",
				Description:       "Challenge scanners",
				Enabled:           true,
				Expression:        `req.agent_class == "scanner"`,
				Action:            "challenge",
				ChallengeProvider: "auto",
				Reason:            "scanner agent",
			},
			{
				ID:                "challenge-http-library",
				Description:       "Challenge generic HTTP libraries",
				Enabled:           true,
				Expression:        `req.agent_class == "http_library"`,
				Action:            "challenge",
				ChallengeProvider: "auto",
				Reason:            "HTTP library agent",
			},
			{
				ID:                "challenge-unverified-crawler",
				Description:       "Challenge search and AI-search agents that are not verified",
				Enabled:           true,
				Expression:        `(req.agent_class == "search_engine" || req.agent_class == "ai_search") && !req.agent_verified`,
				Action:            "challenge",
				ChallengeProvider: "auto",
				Reason:            "unverified search or AI search agent",
			},
			{
				ID:          "limited-verified-crawler",
				Description: "Allow verified crawlers at a limited rate",
				Enabled:     true,
				Expression:  `(req.agent_class == "search_engine" || req.agent_class == "ai_search") && req.agent_verified`,
				Action:      "limited",
				Limits: Limits{
					PerMinute: 60,
					PerHour:   1200,
					PerDay:    20000,
				},
				Reason: "verified search or AI search agent",
			},
			{
				ID:          "allow-human",
				Description: "Allow human visitors with acceptable risk",
				Enabled:     true,
				Expression:  `req.agent_class == "human" && req.risk < 50`,
				Action:      "allow",
				Reason:      "human visitor",
			},
			{
				ID:          "flag-high-risk",
				Description: "Flag high server-observed risk",
				Enabled:     true,
				Expression:  `req.risk >= 70`,
				Action:      "flag",
				Reason:      "high risk score",
			},
		},
	}
}

// Preset returns a named built-in policy. Names are case-insensitive:
// balanced, strict, privacy, or permissive.
func Preset(name string) (Policy, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "balanced":
		return DefaultPolicy(), nil
	case "strict":
		return strictPolicy(), nil
	case "privacy":
		return privacyPolicy(), nil
	case "permissive":
		return permissivePolicy(), nil
	default:
		return Policy{}, fmt.Errorf("%w: %q", ErrUnknownPreset, name)
	}
}

func strictPolicy() Policy {
	return Policy{
		Version:       currentVersion,
		DefaultAction: "challenge",
		Rules: []Rule{
			{
				ID:          "block-ai-training",
				Description: "AI training crawlers are not permitted",
				Enabled:     true,
				Expression:  `req.agent_class == "ai_training"`,
				Action:      "block",
				Reason:      "AI training agent",
			},
			{
				ID:          "block-scanner",
				Description: "Block scanners",
				Enabled:     true,
				Expression:  `req.agent_class == "scanner"`,
				Action:      "block",
				Reason:      "scanner agent",
			},
			{
				ID:          "allow-human",
				Description: "Allow humans below the risk threshold",
				Enabled:     true,
				Expression:  `req.agent_class == "human" && req.risk < 50`,
				Action:      "allow",
				Reason:      "low-risk human visitor",
			},
			{
				ID:          "limited-verified-crawler",
				Description: "Allow verified crawlers at a strict limited rate",
				Enabled:     true,
				Expression:  `(req.agent_class == "search_engine" || req.agent_class == "ai_search") && req.agent_verified`,
				Action:      "limited",
				Limits: Limits{
					PerMinute: 30,
					PerHour:   600,
					PerDay:    10000,
				},
				Reason: "verified search or AI search agent",
			},
			{
				ID:                "challenge-unverified",
				Description:       "Challenge unverified non-human agents with one extra difficulty step",
				Enabled:           true,
				Expression:        `req.agent_class != "human" && !req.agent_verified`,
				Action:            "challenge",
				ChallengeProvider: "auto",
				Harder:            1,
				Reason:            "unverified agent",
			},
		},
	}
}

func privacyPolicy() Policy {
	return Policy{
		Version:       currentVersion,
		DefaultAction: "challenge",
		Rules: []Rule{
			{
				ID:          "block-ai-training",
				Description: "AI training crawlers are not permitted",
				Enabled:     true,
				Expression:  `req.agent_class == "ai_training"`,
				Action:      "block",
				Reason:      "AI training agent",
			},
			{
				ID:                "challenge-scanner",
				Description:       "Challenge scanners",
				Enabled:           true,
				Expression:        `req.agent_class == "scanner"`,
				Action:            "challenge",
				ChallengeProvider: "auto",
				Reason:            "scanner agent",
			},
			{
				ID:                "challenge-http-library",
				Description:       "Challenge generic HTTP libraries",
				Enabled:           true,
				Expression:        `req.agent_class == "http_library"`,
				Action:            "challenge",
				ChallengeProvider: "auto",
				Reason:            "HTTP library agent",
			},
			{
				ID:                "challenge-unverified-crawler",
				Description:       "Challenge search and AI-search agents that are not verified",
				Enabled:           true,
				Expression:        `(req.agent_class == "search_engine" || req.agent_class == "ai_search") && !req.agent_verified`,
				Action:            "challenge",
				ChallengeProvider: "auto",
				Reason:            "unverified search or AI search agent",
			},
			{
				ID:          "limited-verified-crawler",
				Description: "Allow verified crawlers at a limited rate",
				Enabled:     true,
				Expression:  `(req.agent_class == "search_engine" || req.agent_class == "ai_search") && req.agent_verified`,
				Action:      "limited",
				Limits: Limits{
					PerMinute: 60,
					PerHour:   1200,
					PerDay:    20000,
				},
				Reason: "verified search or AI search agent",
			},
			{
				ID:          "allow-human",
				Description: "Allow human visitors with acceptable risk",
				Enabled:     true,
				Expression:  `req.agent_class == "human" && req.risk < 50`,
				Action:      "allow",
				Reason:      "human visitor",
			},
			{
				ID:          "flag-high-risk",
				Description: "Flag very high server-observed risk",
				Enabled:     true,
				Expression:  `req.risk >= 80`,
				Action:      "flag",
				Reason:      "very high risk score",
			},
		},
	}
}

func permissivePolicy() Policy {
	return Policy{
		Version:       currentVersion,
		DefaultAction: "allow",
		Rules:         []Rule{},
	}
}

// Validate checks a policy before it is stored or enforced. All rules are
// checked, including disabled ones. It validates actions, providers, limits,
// harder values, expressions (fields, functions, types, regular expressions,
// CIDRs), shared-list references, rule IDs and the policy version.
func Validate(p Policy) error {
	if p.Version != 0 && p.Version != currentVersion {
		return fmt.Errorf("unsupported policy version %d (want %d)", p.Version, currentVersion)
	}
	if !defaultActions[p.DefaultAction] {
		return fmt.Errorf("invalid default_action %q", p.DefaultAction)
	}
	listNames := make([]string, 0, len(p.SharedLists))
	for name := range p.SharedLists {
		listNames = append(listNames, name)
	}
	sort.Strings(listNames)
	for _, name := range listNames {
		if strings.TrimSpace(name) == "" {
			return errors.New("shared list name must not be empty")
		}
		for i, entry := range p.SharedLists[name] {
			if entry == "" {
				return fmt.Errorf("shared list %q entry %d must not be empty", name, i)
			}
		}
	}
	seen := make(map[string]int, len(p.Rules))
	for i, r := range p.Rules {
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("rules[%d]: id must not be empty", i)
		}
		if prev, ok := seen[r.ID]; ok {
			return fmt.Errorf("rules[%d]: duplicate id %q (first at rules[%d])", i, r.ID, prev)
		}
		seen[r.ID] = i
		if !ruleActions[r.Action] {
			return fmt.Errorf("rule %q: invalid action %q", r.ID, r.Action)
		}
		if r.Harder < 0 || r.Harder > 4 {
			return fmt.Errorf("rule %q: harder must be between 0 and 4", r.ID)
		}
		if !challengeProviders[r.ChallengeProvider] {
			return fmt.Errorf("rule %q: invalid challenge_provider %q", r.ID, r.ChallengeProvider)
		}
		if err := validateLimits(r.Limits); err != nil {
			return fmt.Errorf("rule %q: %w", r.ID, err)
		}
		if strings.TrimSpace(r.Expression) == "" {
			return fmt.Errorf("rule %q: expression must not be empty", r.ID)
		}
		ast, err := Parse(r.Expression)
		if err != nil {
			return fmt.Errorf("rule %q: invalid expression: %w", r.ID, err)
		}
		refs, err := listRefs(ast)
		if err != nil {
			return fmt.Errorf("rule %q: invalid expression: %w", r.ID, err)
		}
		for _, name := range refs {
			if _, ok := p.SharedLists[name]; !ok {
				return fmt.Errorf("rule %q: unknown shared list %q", r.ID, name)
			}
		}
	}
	return nil
}

func validateLimits(l Limits) error {
	if l.PerMinute < 0 || l.PerHour < 0 || l.PerDay < 0 {
		return errors.New("limits must not be negative")
	}
	if l.PerMinute > 0 && l.PerHour > 0 && l.PerMinute > l.PerHour {
		return errors.New("limits.per_minute must not exceed limits.per_hour")
	}
	if l.PerHour > 0 && l.PerDay > 0 && l.PerHour > l.PerDay {
		return errors.New("limits.per_hour must not exceed limits.per_day")
	}
	return nil
}

func orderedRuleIndices(rules []Rule) []int {
	indices := make([]int, len(rules))
	for i := range indices {
		indices[i] = i
	}
	sort.SliceStable(indices, func(a, b int) bool {
		return rules[indices[a]].Priority < rules[indices[b]].Priority
	})
	return indices
}

// Evaluate runs p against req. Enabled rules are visited in priority order
// (lower number first, ties keep slice order). Matching "weigh" rules add
// their Weight (or Weights[rule.ID] when Weight is zero) to the score and
// evaluation continues. The first matching non-weigh rule wins immediately.
// If no rule wins, DefaultAction is returned with Matched=false. Invalid
// expressions are skipped and noted in Trace. Evaluate does not mutate p.
func Evaluate(req Request, p Policy) Decision {
	d := Decision{Trace: make([]string, 0, len(p.Rules)+1)}
	score := 0
	for _, idx := range orderedRuleIndices(p.Rules) {
		r := p.Rules[idx]
		label := r.ID
		if label == "" {
			label = fmt.Sprintf("rules[%d]", idx)
		}
		if !r.Enabled {
			d.Trace = append(d.Trace, fmt.Sprintf("skip %s: disabled", label))
			continue
		}
		ast, err := Parse(r.Expression)
		if err != nil {
			d.Trace = append(d.Trace, fmt.Sprintf("skip %s: invalid expression: %v", label, err))
			continue
		}
		ok, err := Eval(ast, req, p.SharedLists)
		if err != nil {
			d.Trace = append(d.Trace, fmt.Sprintf("skip %s: evaluation error: %v", label, err))
			continue
		}
		if !ok {
			d.Trace = append(d.Trace, fmt.Sprintf("skip %s: no match", label))
			continue
		}
		if r.Action == "weigh" {
			w := r.Weight
			if w == 0 {
				if v, ok := p.Weights[r.ID]; ok {
					w = v
				}
			}
			score += w
			d.Trace = append(d.Trace, fmt.Sprintf("weigh %s: %+d (score=%d)", label, w, score))
			continue
		}
		if !ruleActions[r.Action] || r.Action == "weigh" {
			d.Trace = append(d.Trace, fmt.Sprintf("skip %s: invalid action %q", label, r.Action))
			continue
		}
		d.Action = r.Action
		d.Matched = true
		d.RuleID = r.ID
		d.ChallengeProvider = r.ChallengeProvider
		if (r.Action == "challenge" || r.Action == "harder") && d.ChallengeProvider == "" {
			d.ChallengeProvider = "auto"
		}
		d.Harder = r.Harder
		d.Limits = r.Limits
		d.Score = score
		detail := r.Action
		if r.Reason != "" {
			detail += ": " + r.Reason
		}
		d.Trace = append(d.Trace, fmt.Sprintf("match %s: %s", label, detail))
		return d
	}
	action := p.DefaultAction
	if !defaultActions[action] {
		action = "challenge"
	}
	d.Action = action
	d.Matched = false
	d.RuleID = ""
	d.Harder = 0
	d.Limits = Limits{}
	d.Score = score
	if action == "challenge" {
		d.ChallengeProvider = "auto"
	} else {
		d.ChallengeProvider = ""
	}
	d.Trace = append(d.Trace, fmt.Sprintf("default: %s", action))
	return d
}
