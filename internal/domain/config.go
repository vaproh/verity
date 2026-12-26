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

// ChallengeConfig controls provider selection and provider settings.
type ChallengeConfig struct {
	PassiveApproval  bool             `json:"passive_approval"`
	ForceChallenge   string           `json:"force_challenge"` // "", "auto", "pow", "arithmetic", "image", "text" or "audio"
	InteractiveOrder []string         `json:"interactive_order"`
	StrongOrder      []string         `json:"strong_order"`
	AudioAlternative bool             `json:"audio_alternative"`
	PoW              PoWConfig        `json:"pow"`
	Arithmetic       ArithmeticConfig `json:"arithmetic"`
	Image            ImageConfig      `json:"image"`
	Text             TextConfig       `json:"text"`
	Audio            AudioConfig      `json:"audio"`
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
	Widget    WidgetConfig    `json:"widget"`
	Challenge ChallengeConfig `json:"challenge"`
	Risk      RiskConfig      `json:"risk"`
	Origins   []string        `json:"origins"`
	Hostnames []string        `json:"hostnames"`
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

// DefaultSiteConfig returns the configuration used for new sites.
func DefaultSiteConfig() SiteConfig {
	return SiteConfig{
		Widget: WidgetConfig{
			Theme:            "auto",
			Size:             "normal",
			VerificationMode: "checkbox",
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
			StrongOrder:      []string{ProviderImage, ProviderText},
			AudioAlternative: true,
			PoW:              PoWConfig{Difficulty: 18},
			Arithmetic:       ArithmeticConfig{Operations: []string{"add", "sub", "mul"}, Difficulty: "easy"},
			Image:            ImageConfig{Mode: "mixed", Categories: append([]string(nil), ImageCategories...), Packs: []string{}, GridSize: 9, MaxAttempts: 3},
			Text:             TextConfig{Length: 5, Font: "sans", Background: "light", MaxAttempts: 3},
			Audio:            AudioConfig{Language: "en", Length: 5, MaxAttempts: 3},
		},
		Risk: RiskConfig{
			Thresholds:      RiskThresholds{PassiveApprove: 20, Monitor: 40, Challenge: 70, Strong: 90},
			Collectors:      RiskCollectors{UserAgent: true, Headers: true, Browser: true, Session: true, Behavior: true, Network: false},
			WeightOverrides: map[string]float64{},
		},
		Origins:   []string{},
		Hostnames: []string{},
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
	case "", "auto", ProviderPoW, ProviderArithmetic, ProviderImage, ProviderText, ProviderAudio:
	default:
		return fmt.Errorf("challenge.force_challenge must be empty, auto, pow, arithmetic, image, text or audio")
	}
	if ch.ForceChallenge == ProviderAudio && !ch.AudioAlternative {
		return fmt.Errorf("challenge.force_challenge audio requires challenge.audio_alternative to be enabled")
	}
	if ch.PoW.Difficulty < 10 || ch.PoW.Difficulty > 24 {
		return fmt.Errorf("challenge.pow.difficulty must be between 10 and 24")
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

	if len(c.Origins) > 50 {
		return fmt.Errorf("origins must contain at most 50 entries")
	}
	for _, o := range c.Origins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return fmt.Errorf("origins entry %q must be an origin like https://app.example.com", o)
		}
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
	return t == ProviderArithmetic || t == ProviderImage || t == ProviderText || t == ProviderAudio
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
