package domain

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"

	"github.com/vaproh/verity/internal/policy"
)

// ColorConfig holds widget theme colors (hex CSS colors).
type ColorConfig struct {
	Primary    string `json:"primary"`
	Background string `json:"background"`
	Text       string `json:"text"`
	Border     string `json:"border"`
	Muted      string `json:"muted"`
	Success    string `json:"success"`
	Error      string `json:"error"`
}

// WidgetConfig controls widget appearance. These values are public.
type WidgetConfig struct {
	Theme            string      `json:"theme"`
	Size             string      `json:"size"`
	VerificationMode string      `json:"verification_mode"` // checkbox (click "I'm not a bot" -> popup) or inline (auto-start, inline panel)
	Trigger          string      `json:"trigger"`           // default/inline (embedded card) or floating (corner button)
	Density          string      `json:"density"`           // compact, comfortable or spacious
	Shape            string      `json:"shape"`             // rounded, square or pill
	Position         string      `json:"position"`          // bottom-right, bottom-left, top-right, top-left
	Accent           string      `json:"accent"`            // optional hex color alias for colors.primary
	SuccessAnimation bool        `json:"success_animation"`
	Branding         bool        `json:"branding"`
	Locale           string      `json:"locale"`
	Colors           ColorConfig `json:"colors"`
	Font             string      `json:"font"`
	Radius           int         `json:"radius"`
	Logo             string      `json:"logo"`
	Background       string      `json:"background"`
}

type PoWConfig struct {
	Difficulty int `json:"difficulty"` // leading zero bits
}

type ArithmeticConfig struct {
	Operations []string `json:"operations"` // add, sub, mul
	Difficulty string   `json:"difficulty"` // easy, medium, hard
}

type ImageConfig struct {
	Mode        string   `json:"mode"` // select_category, odd_one_out, pairs, mixed
	Categories  []string `json:"categories"`
	Packs       []string `json:"packs"`     // optional asset pack allowlist; empty = all packs
	GridSize    int      `json:"grid_size"` // 4, 6 or 9
	MaxAttempts int      `json:"max_attempts"`
}

type TextConfig struct {
	Length      int    `json:"length"`
	Font        string `json:"font"`       // sans, serif, mono, bold, mono-bold
	Background  string `json:"background"` // light, dark, random
	MaxAttempts int    `json:"max_attempts"`
}

type AudioConfig struct {
	Language    string `json:"language"` // en, hi, es, fr, de, pt
	Length      int    `json:"length"`
	MaxAttempts int    `json:"max_attempts"`
}

// CognitiveConfig controls procedural vision-agent-resistant puzzles.
type CognitiveConfig struct {
	Families    []string `json:"families"` // hidden_clicks, path_trace, rotate_match, click_order, dot_count, block_fit, slider_fit, sequence_recall; empty = all
	Chain       int      `json:"chain"`    // consecutive puzzles in one challenge: 1 or 2
	MaxAttempts int      `json:"max_attempts"`
}

// ChallengeConfig controls provider selection and provider settings.
type ChallengeConfig struct {
	PassiveApproval  bool             `json:"passive_approval"`
	ForceChallenge   string           `json:"force_challenge"` // "", "auto", "pow", "arithmetic", "image", "text", "audio" or "cognitive"
	InteractiveOrder []string         `json:"interactive_order"`
	StrongOrder      []string         `json:"strong_order"`
	AudioAlternative bool             `json:"audio_alternative"`
	PoW              PoWConfig        `json:"pow"`
	Arithmetic       ArithmeticConfig `json:"arithmetic"`
	Image            ImageConfig      `json:"image"`
	Text             TextConfig       `json:"text"`
	Audio            AudioConfig      `json:"audio"`
	Cognitive        CognitiveConfig  `json:"cognitive"`
}

// RiskThresholds are exclusive upper bounds for each band.
type RiskThresholds struct {
	PassiveApprove int `json:"passive_approve"`
	Monitor        int `json:"monitor"`
	Challenge      int `json:"challenge"`
	Strong         int `json:"strong"`
}

type RiskCollectors struct {
	UserAgent bool `json:"useragent"`
	Headers   bool `json:"headers"`
	Browser   bool `json:"browser"`
	Session   bool `json:"session"`
	Behavior  bool `json:"behavior"`
	Network   bool `json:"network"`
}

type RiskConfig struct {
	Thresholds      RiskThresholds     `json:"thresholds"`
	Collectors      RiskCollectors     `json:"collectors"`
	WeightOverrides map[string]float64 `json:"weight_overrides"`
}

// SiteConfig is the full per-site configuration document.
type SiteConfig struct {
	Widget       WidgetConfig      `json:"widget"`
	Challenge    ChallengeConfig   `json:"challenge"`
	Risk         RiskConfig        `json:"risk"`
	ActionPolicy ActionPolicies    `json:"action_policy"`
	AgentPolicy  AgentPolicyConfig `json:"agent_policy"`
	Traffic      TrafficConfig     `json:"traffic"`
	Policies     PolicyConfig      `json:"policies"`
	Origins      []string          `json:"origins"`
	Hostnames    []string          `json:"hostnames"`
}

// ActionPolicy controls assurance, token lifetime, optional client IP binding
// and token mint quotas for one action (or the site default).
type ActionPolicy struct {
	MinAssurance    string `json:"min_assurance"` // any | pow | interactive | strong
	TokenTTLSeconds int    `json:"token_ttl_seconds"`
	BindRemoteIP    string `json:"bind_remoteip"`  // off | exact | subnet
	MaxPerMinute    int    `json:"max_per_minute"` // 0 = unlimited
	MaxPerHour      int    `json:"max_per_hour"`
	MaxPerDay       int    `json:"max_per_day"`
}

// ActionPolicies holds the default policy and per-action overrides.
type ActionPolicies struct {
	Default ActionPolicy            `json:"default"`
	Actions map[string]ActionPolicy `json:"actions"`
}

// AgentMatch selects crawler/agent traffic for a policy rule.
type AgentMatch struct {
	Category string `json:"category,omitempty"`
	Crawler  string `json:"crawler,omitempty"`
	Verified *bool  `json:"verified,omitempty"`
}

type AgentLimits struct {
	PerMinute int `json:"per_minute,omitempty"`
	PerDay    int `json:"per_day,omitempty"`
}

type AgentRule struct {
	Match             AgentMatch  `json:"match"`
	Action            string      `json:"action"` // allow | limited | challenge | block
	Limits            AgentLimits `json:"limits,omitempty"`
	ChallengeProvider string      `json:"challenge_provider,omitempty"` // pow | auto
}

type AgentPolicyConfig struct {
	Enabled                  bool        `json:"enabled"`
	DefaultAction            string      `json:"default_action"`
	DefaultChallengeProvider string      `json:"default_challenge_provider"`
	Rules                    []AgentRule `json:"rules"`
}

// TrafficConfig configures automatic traffic-mode escalation and ticket PoW.
type TrafficConfig struct {
	AutoEscalate       bool `json:"auto_escalate"`
	TicketDifficulty   int  `json:"ticket_difficulty"`
	GuardedAbusePerMin int  `json:"guarded_abuse_per_min"`
	AttackAbusePerMin  int  `json:"attack_abuse_per_min"`
}

var (
	AssuranceLevels = []string{"any", "pow", "interactive", "strong"}
	RemoteIPBinds   = []string{"off", "exact", "subnet"}
	AgentActions    = []string{"allow", "limited", "challenge", "block"}
	AgentCategories = []string{"ai_search", "ai_training", "ai_crawler_other", "search_engine", "browser_automation", "scanner", "http_library", "unknown_agent"}
	AgentProviders  = []string{"pow", "auto"}
)

func DefaultActionPolicy() ActionPolicy {
	return ActionPolicy{MinAssurance: "pow", TokenTTLSeconds: 120, BindRemoteIP: "off", MaxPerMinute: 60, MaxPerHour: 1000, MaxPerDay: 10000}
}

func DefaultAgentPolicy() AgentPolicyConfig {
	f, t := false, true
	return AgentPolicyConfig{
		Enabled:                  true,
		DefaultAction:            "challenge",
		DefaultChallengeProvider: "pow",
		Rules: []AgentRule{
			{Match: AgentMatch{Category: "ai_training"}, Action: "block"},
			{Match: AgentMatch{Category: "ai_search", Verified: &f}, Action: "challenge", ChallengeProvider: "pow"},
			{Match: AgentMatch{Category: "search_engine", Verified: &f}, Action: "challenge", ChallengeProvider: "pow"},
			{Match: AgentMatch{Category: "ai_search", Verified: &t}, Action: "limited", Limits: AgentLimits{PerMinute: 60, PerDay: 10000}},
			{Match: AgentMatch{Category: "search_engine", Verified: &t}, Action: "limited", Limits: AgentLimits{PerMinute: 60, PerDay: 10000}},
		},
	}
}

// ImageCategories are the built-in image pack categories.
var ImageCategories = []string{"animals", "vehicles", "food", "nature", "objects", "architecture", "household"}

// validPackName matches the characters sanitizePack keeps for uploaded and
// built-in pack names: 1 KB letters/digits/hyphen/underscore, max 40 runes.
func validPackName(s string) bool {
	n := 0
	for _, r := range s {
		n++
		if n > 40 {
			return false
		}
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return n > 0
}

// AudioLanguages are the bundled audio languages.
var AudioLanguages = []string{"en", "hi", "es", "fr", "de", "pt"}

// PolicyConfig is an ordered first-match policy rules document. Version 0 (the
// default) disables the rules engine so v2 behavior is unchanged until a site
// opts into rules.
type PolicyConfig struct {
	Version       int                 `json:"version"`
	DefaultAction string              `json:"default_action"`
	Rules         []PolicyRule        `json:"rules"`
	SharedLists   map[string][]string `json:"shared_lists,omitempty"`
	Weights       map[string]int      `json:"weights,omitempty"`
}

// PolicyRule is one ordered rule. Expression uses the CEL-like subset
// documented in docs/POLICY_RULES.md.
type PolicyRule struct {
	ID                string       `json:"id"`
	Description       string       `json:"description,omitempty"`
	Priority          int          `json:"priority,omitempty"`
	Enabled           bool         `json:"enabled"`
	Expression        string       `json:"expression"`
	Action            string       `json:"action"`
	Weight            int          `json:"weight,omitempty"`
	ChallengeProvider string       `json:"challenge_provider,omitempty"`
	Harder            int          `json:"harder,omitempty"`
	Limits            PolicyLimits `json:"limits,omitempty"`
	Reason            string       `json:"reason,omitempty"`
}

// PolicyLimits caps limited policy tokens.
type PolicyLimits struct {
	PerMinute int `json:"per_minute,omitempty"`
	PerHour   int `json:"per_hour,omitempty"`
	PerDay    int `json:"per_day,omitempty"`
}

// ToPolicy converts the JSON document into the policy engine's type.
func (p PolicyConfig) ToPolicy() policy.Policy {
	b, _ := json.Marshal(p)
	var out policy.Policy
	_ = json.Unmarshal(b, &out)
	return out
}

// DefaultPolicyConfig returns a disabled policy document.
func DefaultPolicyConfig() PolicyConfig {
	return PolicyConfig{Version: 0, DefaultAction: "allow", Rules: []PolicyRule{}, SharedLists: map[string][]string{}}
}

// DefaultSiteConfig returns the configuration used for new sites.
func DefaultSiteConfig() SiteConfig {
	return SiteConfig{
		Widget: WidgetConfig{
			Theme:            "auto",
			Size:             "normal",
			VerificationMode: "checkbox",
			Trigger:          "inline",
			Density:          "comfortable",
			Shape:            "rounded",
			Position:         "bottom-right",
			Accent:           "",
			SuccessAnimation: true,
			Branding:         true,
			Locale:           "auto",
			Colors: ColorConfig{
				Primary:    "#6366f1",
				Background: "#ffffff",
				Text:       "#18181b",
				Border:     "#e4e4e7",
				Muted:      "#71717a",
				Success:    "#16a34a",
				Error:      "#dc2626",
			},
			Font:   "",
			Radius: 12,
			Logo:   "",
		},
		Challenge: ChallengeConfig{
			PassiveApproval:  true,
			ForceChallenge:   "",
			InteractiveOrder: []string{ProviderArithmetic, ProviderImage, ProviderText},
			StrongOrder:      []string{ProviderCognitive, ProviderImage, ProviderText},
			AudioAlternative: true,
			PoW:              PoWConfig{Difficulty: 8},
			Arithmetic:       ArithmeticConfig{Operations: []string{"add", "sub", "mul"}, Difficulty: "easy"},
			Image:            ImageConfig{Mode: "mixed", Categories: append([]string(nil), ImageCategories...), Packs: []string{}, GridSize: 9, MaxAttempts: 3},
			Text:             TextConfig{Length: 5, Font: "sans", Background: "light", MaxAttempts: 3},
			Audio:            AudioConfig{Language: "en", Length: 5, MaxAttempts: 3},
			Cognitive:        CognitiveConfig{Families: []string{}, Chain: 1, MaxAttempts: 3},
		},
		Risk: RiskConfig{
			Thresholds:      RiskThresholds{PassiveApprove: 20, Monitor: 40, Challenge: 70, Strong: 90},
			Collectors:      RiskCollectors{UserAgent: true, Headers: true, Browser: true, Session: true, Behavior: true, Network: false},
			WeightOverrides: map[string]float64{},
		},
		ActionPolicy: ActionPolicies{Default: DefaultActionPolicy(), Actions: map[string]ActionPolicy{}},
		AgentPolicy:  DefaultAgentPolicy(),
		Traffic:      TrafficConfig{AutoEscalate: true, TicketDifficulty: 8, GuardedAbusePerMin: 30, AttackAbusePerMin: 120},
		Policies:     DefaultPolicyConfig(),
		Origins:      []string{},
		Hostnames:    []string{},
	}
}

// Clone returns a deep copy via JSON round-trip.
func (c SiteConfig) Clone() SiteConfig {
	var out SiteConfig
	b, _ := json.Marshal(c)
	_ = json.Unmarshal(b, &out)
	if out.Risk.WeightOverrides == nil {
		out.Risk.WeightOverrides = map[string]float64{}
	}
	if out.ActionPolicy.Actions == nil {
		out.ActionPolicy.Actions = map[string]ActionPolicy{}
	}
	if out.Policies.SharedLists == nil {
		out.Policies.SharedLists = map[string][]string{}
	}
	if out.Policies.Rules == nil {
		out.Policies.Rules = []PolicyRule{}
	}
	return out
}

func (c SiteConfig) MarshalJSON() ([]byte, error) {
	type alias SiteConfig
	return json.Marshal(alias(c))
}

var (
	hexColorRe  = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$`)
	safeTokenRe = regexp.MustCompile(`^[a-z0-9_-]+$`)
	fontRe      = regexp.MustCompile(`^[A-Za-z0-9 _,"'\-.]{0,120}$`)
	badBgRe     = regexp.MustCompile(`(?i)url\s*\(|expression\s*\(|javascript:`)
)

var (
	actionRe  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
	crawlerRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
)

func validateActionPolicy(prefix string, ap ActionPolicy) error {
	if !contains(AssuranceLevels, ap.MinAssurance) {
		return fmt.Errorf("%s.min_assurance must be any, pow, interactive or strong", prefix)
	}
	if ap.TokenTTLSeconds < 5 || ap.TokenTTLSeconds > 900 {
		return fmt.Errorf("%s.token_ttl_seconds must be between 5 and 900", prefix)
	}
	if !contains(RemoteIPBinds, ap.BindRemoteIP) {
		return fmt.Errorf("%s.bind_remoteip must be off, exact or subnet", prefix)
	}
	for name, v := range map[string]int{"max_per_minute": ap.MaxPerMinute, "max_per_hour": ap.MaxPerHour, "max_per_day": ap.MaxPerDay} {
		if v < 0 || v > 1000000 {
			return fmt.Errorf("%s.%s must be between 0 and 1000000", prefix, name)
		}
	}
	return nil
}

// AssuranceForProvider maps a token's originating challenge type to an assurance level.
func AssuranceForProvider(provider string) int {
	switch provider {
	case ProviderPoW, "agent_policy":
		return 1
	case ProviderArithmetic, ProviderImage, ProviderText, ProviderAudio, ProviderCognitive:
		return 2
	default:
		return 0
	}
}

// Validate checks the configuration for security and sanity. It returns a
// human-readable error describing the first problem.
func (c *SiteConfig) Validate() error {
	w := &c.Widget
	switch w.Theme {
	case "auto", "light", "dark":
	default:
		return fmt.Errorf("widget.theme must be auto, light or dark")
	}
	switch w.Size {
	case "compact", "normal", "expanded":
	default:
		return fmt.Errorf("widget.size must be compact, normal or expanded")
	}
	switch w.VerificationMode {
	case "checkbox", "inline":
	default:
		return fmt.Errorf("widget.verification_mode must be checkbox or inline")
	}
	if w.Trigger == "" {
		c.Widget.Trigger = "inline"
	}
	if c.Widget.Trigger == "default" {
		c.Widget.Trigger = "inline"
	}
	if !contains([]string{"inline", "floating"}, c.Widget.Trigger) {
		return fmt.Errorf("widget.trigger must be inline/default or floating")
	}
	if w.Density == "" {
		c.Widget.Density = "comfortable"
	}
	if !contains([]string{"comfortable", "compact", "spacious"}, c.Widget.Density) {
		return fmt.Errorf("widget.density must be compact, comfortable or spacious")
	}
	if w.Shape == "" {
		c.Widget.Shape = "rounded"
	}
	if !contains([]string{"rounded", "square", "pill"}, c.Widget.Shape) {
		return fmt.Errorf("widget.shape must be rounded, square or pill")
	}
	if w.Position == "" {
		c.Widget.Position = "bottom-right"
	}
	if !contains([]string{"bottom-right", "bottom-left", "top-right", "top-left"}, c.Widget.Position) {
		return fmt.Errorf("widget.position must be bottom-right, bottom-left, top-right or top-left")
	}
	if w.Accent != "" && !hexColorRe.MatchString(c.Widget.Accent) {
		return fmt.Errorf("widget.accent must be a hex color")
	}
	if w.Locale != "auto" {
		if !contains([]string{"en", "hi", "es", "fr", "de", "pt"}, w.Locale) {
			return fmt.Errorf("widget.locale is not supported")
		}
	}
	for name, col := range map[string]string{
		"primary": w.Colors.Primary, "background": w.Colors.Background, "text": w.Colors.Text,
		"border": w.Colors.Border, "muted": w.Colors.Muted, "success": w.Colors.Success, "error": w.Colors.Error,
	} {
		if !hexColorRe.MatchString(col) {
			return fmt.Errorf("widget.colors.%s must be a hex color", name)
		}
	}
	if w.Radius < 0 || w.Radius > 48 {
		return fmt.Errorf("widget.radius must be between 0 and 48")
	}
	if len(w.Font) > 120 || !fontRe.MatchString(w.Font) {
		return fmt.Errorf("widget.font contains unsupported characters")
	}
	if w.Logo != "" {
		if err := validateURLOrPath(w.Logo, 2048); err != nil {
			return fmt.Errorf("widget.logo: %w", err)
		}
	}
	if len(w.Background) > 240 || strings.ContainsAny(w.Background, "<>{};\\\r\n") || badBgRe.MatchString(w.Background) {
		return fmt.Errorf("widget.background must be at most 240 characters and cannot contain url(), expression(), javascript: or < > { } ; \\")
	}

	ch := &c.Challenge
	if len(ch.InteractiveOrder) == 0 {
		return fmt.Errorf("challenge.interactive_order must not be empty")
	}
	for _, t := range ch.InteractiveOrder {
		if !isInteractiveProvider(t) {
			return fmt.Errorf("challenge.interactive_order contains unsupported provider %q", t)
		}
	}
	for _, t := range ch.StrongOrder {
		if !isInteractiveProvider(t) {
			return fmt.Errorf("challenge.strong_order contains unsupported provider %q", t)
		}
	}
	switch ch.ForceChallenge {
	case "", "auto", ProviderPoW, ProviderArithmetic, ProviderImage, ProviderText, ProviderAudio, ProviderCognitive:
	default:
		return fmt.Errorf("challenge.force_challenge must be empty, auto, pow, arithmetic, image, text, audio or cognitive")
	}
	if ch.ForceChallenge == ProviderAudio && !ch.AudioAlternative {
		return fmt.Errorf("challenge.force_challenge audio requires challenge.audio_alternative to be enabled")
	}
	if ch.PoW.Difficulty < 4 || ch.PoW.Difficulty > 12 {
		return fmt.Errorf("challenge.pow.difficulty must be between 4 and 12")
	}
	if len(ch.Arithmetic.Operations) == 0 {
		return fmt.Errorf("challenge.arithmetic.operations must not be empty")
	}
	for _, op := range ch.Arithmetic.Operations {
		if op != "add" && op != "sub" && op != "mul" {
			return fmt.Errorf("challenge.arithmetic.operations contains unsupported operation %q", op)
		}
	}
	if !contains([]string{"easy", "medium", "hard"}, ch.Arithmetic.Difficulty) {
		return fmt.Errorf("challenge.arithmetic.difficulty must be easy, medium or hard")
	}
	if !contains([]string{"select_category", "odd_one_out", "pairs", "mixed"}, ch.Image.Mode) {
		return fmt.Errorf("challenge.image.mode is not supported")
	}
	if len(ch.Image.Categories) == 0 {
		return fmt.Errorf("challenge.image.categories must not be empty")
	}
	for _, cat := range ch.Image.Categories {
		if !contains(ImageCategories, cat) {
			return fmt.Errorf("challenge.image.categories contains unknown category %q", cat)
		}
	}
	if len(ch.Image.Packs) > 20 {
		return fmt.Errorf("challenge.image.packs must contain at most 20 packs")
	}
	seenPacks := make(map[string]bool, len(ch.Image.Packs))
	for _, p := range ch.Image.Packs {
		if !validPackName(p) || seenPacks[p] {
			return fmt.Errorf("challenge.image.packs contains an invalid or duplicate pack name %q", p)
		}
		seenPacks[p] = true
	}
	if !contains([]string{"4", "6", "9"}, fmt.Sprint(ch.Image.GridSize)) {
		return fmt.Errorf("challenge.image.grid_size must be 4, 6 or 9")
	}
	if ch.Image.MaxAttempts < 1 || ch.Image.MaxAttempts > 10 {
		return fmt.Errorf("challenge.image.max_attempts must be between 1 and 10")
	}
	if ch.Text.Length < 4 || ch.Text.Length > 8 {
		return fmt.Errorf("challenge.text.length must be between 4 and 8")
	}
	if !contains([]string{"sans", "mono", "bold", "mono-bold"}, ch.Text.Font) {
		return fmt.Errorf("challenge.text.font is not supported")
	}
	if !contains([]string{"light", "dark", "random"}, ch.Text.Background) {
		return fmt.Errorf("challenge.text.background must be light, dark or random")
	}
	if ch.Text.MaxAttempts < 1 || ch.Text.MaxAttempts > 10 {
		return fmt.Errorf("challenge.text.max_attempts must be between 1 and 10")
	}
	if !contains(AudioLanguages, ch.Audio.Language) {
		return fmt.Errorf("challenge.audio.language is not supported")
	}
	if ch.Audio.Length < 4 || ch.Audio.Length > 8 {
		return fmt.Errorf("challenge.audio.length must be between 4 and 8")
	}
	if ch.Audio.MaxAttempts < 1 || ch.Audio.MaxAttempts > 10 {
		return fmt.Errorf("challenge.audio.max_attempts must be between 1 and 10")
	}

	th := c.Risk.Thresholds
	if th.PassiveApprove < 1 || th.PassiveApprove >= th.Monitor || th.Monitor >= th.Challenge || th.Challenge >= th.Strong || th.Strong > 100 {
		return fmt.Errorf("risk.thresholds must be strictly ascending values between 1 and 100 (passive_approve < monitor < challenge < strong <= 100)")
	}
	for name, wgt := range c.Risk.WeightOverrides {
		if wgt < 0 || wgt > 10 {
			return fmt.Errorf("risk.weight_overrides.%s must be between 0 and 10", name)
		}
		if name == "" || len(name) > 64 {
			return fmt.Errorf("risk.weight_overrides contains an invalid signal name")
		}
	}

	if err := validateActionPolicy("action_policy.default", c.ActionPolicy.Default); err != nil {
		return err
	}
	if len(c.ActionPolicy.Actions) > 50 {
		return fmt.Errorf("action_policy.actions must contain at most 50 actions")
	}
	for name, ap := range c.ActionPolicy.Actions {
		if !actionRe.MatchString(name) {
			return fmt.Errorf("action_policy.actions contains an invalid action name %q", name)
		}
		if err := validateActionPolicy("action_policy.actions."+name, ap); err != nil {
			return err
		}
	}
	if ap := c.AgentPolicy; true {
		if ap.DefaultAction == "" || !contains(AgentActions, ap.DefaultAction) {
			return fmt.Errorf("agent_policy.default_action must be allow, limited, challenge or block")
		}
		if ap.DefaultChallengeProvider == "" {
			ap.DefaultChallengeProvider = "pow"
			c.AgentPolicy.DefaultChallengeProvider = "pow"
		}
		if !contains(AgentProviders, ap.DefaultChallengeProvider) {
			return fmt.Errorf("agent_policy.default_challenge_provider must be pow or auto")
		}
		if len(ap.Rules) > 50 {
			return fmt.Errorf("agent_policy.rules must contain at most 50 rules")
		}
		for i, r := range ap.Rules {
			if r.Match.Category == "" && r.Match.Crawler == "" && r.Match.Verified == nil {
				return fmt.Errorf("agent_policy.rules[%d].match must select a category, crawler or verified state", i)
			}
			if r.Match.Category != "" && !contains(AgentCategories, r.Match.Category) {
				return fmt.Errorf("agent_policy.rules[%d].match.category is not supported", i)
			}
			if len(r.Match.Crawler) > 64 || (r.Match.Crawler != "" && !crawlerRe.MatchString(r.Match.Crawler)) {
				return fmt.Errorf("agent_policy.rules[%d].match.crawler is invalid", i)
			}
			if !contains(AgentActions, r.Action) {
				return fmt.Errorf("agent_policy.rules[%d].action must be allow, limited, challenge or block", i)
			}
			if r.ChallengeProvider != "" && !contains(AgentProviders, r.ChallengeProvider) {
				return fmt.Errorf("agent_policy.rules[%d].challenge_provider must be pow or auto", i)
			}
			if r.Limits.PerMinute < 0 || r.Limits.PerMinute > 1000000 || r.Limits.PerDay < 0 || r.Limits.PerDay > 100000000 {
				return fmt.Errorf("agent_policy.rules[%d].limits are out of range", i)
			}
		}
	}
	if err := validatePolicies(&c.Policies); err != nil {
		return err
	}
	if ctl := c.Policies.ToPolicy(); ctl.Version != 0 || len(ctl.Rules) > 0 || ctl.DefaultAction != "allow" {
		if err := policy.Validate(ctl); err != nil {
			return fmt.Errorf("policies: %w", err)
		}
	}
	if c.Traffic.TicketDifficulty < 4 || c.Traffic.TicketDifficulty > 12 {
		return fmt.Errorf("traffic.ticket_difficulty must be between 4 and 12")
	}
	if c.Traffic.GuardedAbusePerMin < 1 || c.Traffic.AttackAbusePerMin <= c.Traffic.GuardedAbusePerMin || c.Traffic.AttackAbusePerMin > 1000000 {
		return fmt.Errorf("traffic abuse thresholds must be ascending between 1 and 1000000")
	}
	if len(c.Origins) > 50 {
		return fmt.Errorf("origins must contain at most 50 entries")
	}
	for _, o := range c.Origins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return fmt.Errorf("origins entry %q must be an origin like https://app.example.com", o)
		}
	}
	if ch.Cognitive.Chain < 1 || ch.Cognitive.Chain > 2 {
		return fmt.Errorf("challenge.cognitive.chain must be 1 or 2")
	}
	if ch.Cognitive.MaxAttempts < 1 || ch.Cognitive.MaxAttempts > 5 {
		return fmt.Errorf("challenge.cognitive.max_attempts must be between 1 and 5")
	}
	if len(ch.Cognitive.Families) > 8 {
		return fmt.Errorf("challenge.cognitive.families must contain at most 8 entries")
	}
	seenCF := map[string]bool{}
	for _, f := range ch.Cognitive.Families {
		if f != "hidden_clicks" && f != "path_trace" && f != "rotate_match" &&
			f != "click_order" && f != "dot_count" && f != "block_fit" && f != "slider_fit" &&
			f != "sequence_recall" {
			return fmt.Errorf("challenge.cognitive.families contains unsupported family %q", f)
		}
		if seenCF[f] {
			return fmt.Errorf("challenge.cognitive.families contains duplicate %q", f)
		}
		seenCF[f] = true
	}
	if len(c.Hostnames) > 50 {
		return fmt.Errorf("hostnames must contain at most 50 entries")
	}
	for _, h := range c.Hostnames {
		if len(h) == 0 || len(h) > 253 || strings.ContainsAny(h, " /\\:@") {
			return fmt.Errorf("hostnames entry %q is not a valid hostname", h)
		}
	}
	return nil
}

func isInteractiveProvider(t string) bool {
	return t == ProviderArithmetic || t == ProviderImage || t == ProviderText || t == ProviderAudio || t == ProviderCognitive
}

func validateURLOrPath(v string, max int) error {
	if len(v) > max {
		return errors.New("value is too long")
	}
	if strings.ContainsAny(v, "<>\"'\\") {
		return errors.New("value contains unsupported characters")
	}
	if strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") {
		return nil
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return errors.New("must be an http(s) URL or an absolute path")
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// MergeConfig applies an RFC 7386 style JSON merge patch to the current config.
// Unlike plain merge patch, null deletes a key and reverts it to the default
// value. Unknown keys are rejected.
func MergeConfig(current SiteConfig, patch []byte) (SiteConfig, error) {
	patch = bytes.TrimSpace(patch)
	if len(patch) == 0 || bytes.Equal(patch, []byte("null")) {
		return current.Clone(), current.Validate()
	}
	var pm map[string]any
	if err := json.Unmarshal(patch, &pm); err != nil {
		return SiteConfig{}, fmt.Errorf("config patch must be a JSON object: %w", err)
	}
	base := toMap(DefaultSiteConfig())
	overlayMap(base, toMap(current))
	// Action/agent policy sections are replaced as a whole so removing an
	// action override or agent rule is possible with JSON merge patches.
	for _, k := range []string{"action_policy", "agent_policy"} {
		if v, ok := pm[k]; ok && v != nil {
			base[k] = v
		}
	}
	merged := mergePatch(base, pm)
	buf, err := json.Marshal(merged)
	if err != nil {
		return SiteConfig{}, err
	}
	cfg := DefaultSiteConfig()
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return SiteConfig{}, fmt.Errorf("invalid config: %w", err)
	}
	if cfg.Risk.WeightOverrides == nil {
		cfg.Risk.WeightOverrides = map[string]float64{}
	}
	cfg.Risk.WeightOverrides = pruneZeroWeights(cfg.Risk.WeightOverrides)
	if err := cfg.Validate(); err != nil {
		return SiteConfig{}, err
	}
	return cfg, nil
}

// pruneZeroWeights keeps weight 0 (explicitly disabling a signal) so nothing is pruned.
func pruneZeroWeights(m map[string]float64) map[string]float64 { return m }

func toMap(v any) map[string]any {
	b, _ := json.Marshal(v)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	if m == nil {
		m = map[string]any{}
	}
	return m
}

func overlayMap(dst, src map[string]any) {
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				overlayMap(dm, sm)
				continue
			}
		}
		dst[k] = v
	}
}

func mergePatch(dst, patch map[string]any) map[string]any {
	for k, v := range patch {
		if v == nil {
			delete(dst, k)
			continue
		}
		if pm, ok := v.(map[string]any); ok {
			dm, ok := dst[k].(map[string]any)
			if !ok {
				dm = map[string]any{}
			}
			dst[k] = mergePatch(dm, pm)
			continue
		}
		dst[k] = v
	}
	return dst
}

func validatePolicies(p *PolicyConfig) error {
	if p.Version == 0 && len(p.Rules) == 0 && (p.DefaultAction == "" || p.DefaultAction == "allow") {
		return nil
	}
	if p.Version != 0 && p.Version != 1 {
		return fmt.Errorf("policies.version must be 0 or 1")
	}
	if p.DefaultAction == "" {
		p.DefaultAction = "allow"
	}
	if !contains([]string{"allow", "challenge", "block", "flag", "maze"}, p.DefaultAction) {
		return fmt.Errorf("policies.default_action must be allow, challenge, block, flag or maze")
	}
	if len(p.Rules) > 100 {
		return fmt.Errorf("policies.rules must contain at most 100 rules")
	}
	seen := map[string]bool{}
	for i, r := range p.Rules {
		if r.ID == "" || len(r.ID) > 64 || seen[r.ID] {
			return fmt.Errorf("policies.rules[%d].id must be a unique non-empty string up to 64 characters", i)
		}
		if strings.ContainsAny(r.ID, " \t\r\n<>") {
			return fmt.Errorf("policies.rules[%d].id contains unsupported characters", i)
		}
		seen[r.ID] = true
		trimmed := strings.TrimSpace(r.Expression)
		if r.Enabled && (trimmed == "" || len(trimmed) > 1024) {
			return fmt.Errorf("policies.rules[%d].expression must be 1..1024 characters", i)
		}
		if !contains([]string{"allow", "challenge", "block", "flag", "harder", "limited", "maze", "weigh"}, r.Action) {
			return fmt.Errorf("policies.rules[%d].action must be allow, challenge, block, flag, harder, limited, maze or weigh", i)
		}
		if r.ChallengeProvider != "" && !contains([]string{"auto", "pow", "image", "text", "arithmetic", "audio"}, r.ChallengeProvider) {
			return fmt.Errorf("policies.rules[%d].challenge_provider is not supported", i)
		}
		if r.Harder < 0 || r.Harder > 4 {
			return fmt.Errorf("policies.rules[%d].harder must be between 0 and 4", i)
		}
		if r.Weight < -100 || r.Weight > 100 {
			return fmt.Errorf("policies.rules[%d].weight must be between -100 and 100", i)
		}
		if r.Limits.PerMinute < 0 || r.Limits.PerHour < 0 || r.Limits.PerDay < 0 {
			return fmt.Errorf("policies.rules[%d].limits must not be negative", i)
		}
		if len(r.Description) > 240 || len(r.Reason) > 240 {
			return fmt.Errorf("policies.rules[%d] description/reason is too long", i)
		}
	}
	if len(p.SharedLists) > 20 {
		return fmt.Errorf("policies.shared_lists must contain at most 20 lists")
	}
	for name, list := range p.SharedLists {
		if name == "" || len(name) > 64 || strings.ContainsAny(name, " \t\r\n") {
			return fmt.Errorf("policies.shared_lists contains an invalid list name %q", name)
		}
		if len(list) > 500 {
			return fmt.Errorf("policies.shared_lists.%s must contain at most 500 entries", name)
		}
	}
	if len(p.Weights) > 50 {
		return fmt.Errorf("policies.weights must contain at most 50 entries")
	}
	for name, w := range p.Weights {
		if name == "" || len(name) > 64 || w < -100 || w > 100 {
			return fmt.Errorf("policies.weights.%s must be between -100 and 100", name)
		}
	}
	return nil
}
