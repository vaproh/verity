package domain

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDefaultSiteConfigValidates(t *testing.T) {
	cfg := DefaultSiteConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config must be valid: %v", err)
	}
	if len(cfg.Challenge.InteractiveOrder) == 0 || len(cfg.Challenge.StrongOrder) == 0 {
		t.Fatal("default challenge orders must not be empty")
	}
	// Clone must be independent.
	clone := cfg.Clone()
	clone.Widget.Colors.Primary = "#000000"
	clone.Challenge.InteractiveOrder[0] = "pow"
	if cfg.Widget.Colors.Primary == "#000000" || cfg.Challenge.InteractiveOrder[0] == "pow" {
		t.Fatal("Clone shares memory with the original")
	}
}

func TestMergeConfigPartialPatches(t *testing.T) {
	base := DefaultSiteConfig()
	base.Widget.Theme = "dark"
	base.Origins = []string{"https://app.example.com"}

	// Patch only the widget size: everything else stays as-is.
	merged, err := MergeConfig(base, []byte(`{"widget":{"size":"compact"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if merged.Widget.Size != "compact" {
		t.Fatalf("size not patched: %q", merged.Widget.Size)
	}
	if merged.Widget.Theme != "dark" {
		t.Fatalf("existing values lost: %q", merged.Widget.Theme)
	}
	if len(merged.Origins) != 1 || merged.Origins[0] != "https://app.example.com" {
		t.Fatalf("origins lost: %v", merged.Origins)
	}
	if merged.Challenge.PoW.Difficulty != 8 {
		t.Fatalf("untouched defaults want 8: %d", merged.Challenge.PoW.Difficulty)
	}

	// null resets a key to its default value.
	merged, err = MergeConfig(merged, []byte(`{"widget":{"theme":null,"size":null}}`))
	if err != nil {
		t.Fatal(err)
	}
	if merged.Widget.Theme != "auto" || merged.Widget.Size != "normal" {
		t.Fatalf("null did not restore defaults: theme=%q size=%q", merged.Widget.Theme, merged.Widget.Size)
	}

	// Arrays are replaced wholesale.
	merged, err = MergeConfig(merged, []byte(`{"challenge":{"interactive_order":["image","text"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Challenge.InteractiveOrder) != 2 || merged.Challenge.InteractiveOrder[0] != "image" {
		t.Fatalf("array not replaced: %v", merged.Challenge.InteractiveOrder)
	}

	// Risk weight overrides merge into the map.
	merged, err = MergeConfig(merged, []byte(`{"risk":{"weight_overrides":{"ua.crawler":0}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := merged.Risk.WeightOverrides["ua.crawler"]; !ok || v != 0 {
		t.Fatalf("weight override missing: %v", merged.Risk.WeightOverrides)
	}
	// Clearing the map via null resets it.
	merged, err = MergeConfig(merged, []byte(`{"risk":{"weight_overrides":null}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(merged.Risk.WeightOverrides) != 0 {
		t.Fatalf("weight overrides not cleared: %v", merged.Risk.WeightOverrides)
	}

	// Empty patch is a no-op.
	same, err := MergeConfig(base, nil)
	if err != nil || same.Widget.Theme != "dark" {
		t.Fatalf("empty patch failed: %v", err)
	}
}

func TestMergeConfigRejectsInvalidInput(t *testing.T) {
	base := DefaultSiteConfig()
	cases := map[string]string{
		"unknown top-level key": `{"bogus":1}`,
		"unknown widget key":    `{"widget":{"glow":true}}`,
		"bad theme":             `{"widget":{"theme":"neon"}}`,
		"bad color":             `{"widget":{"colors":{"primary":"red"}}}`,
		"bad radius":            `{"widget":{"radius":100}}`,
		"bad font chars":        `{"widget":{"font":"Arial; } body{display:none"}}`,
		"bad logo scheme":       `{"widget":{"logo":"javascript:alert(1)"}}`,
		"empty order":           `{"challenge":{"interactive_order":[]}}`,
		"order with passive":    `{"challenge":{"interactive_order":["passive"]}}`,
		"bad pow difficulty":    `{"challenge":{"pow":{"difficulty":30}}}`,
		"low pow difficulty":    `{"challenge":{"pow":{"difficulty":1}}}`,
		"bad arithmetic op":     `{"challenge":{"arithmetic":{"operations":["div"]}}}`,
		"empty arithmetic ops":  `{"challenge":{"arithmetic":{"operations":[]}}}`,
		"bad arithmetic level":  `{"challenge":{"arithmetic":{"difficulty":"insane"}}}`,
		"bad image mode":        `{"challenge":{"image":{"mode":"guess"}}}`,
		"bad image category":    `{"challenge":{"image":{"categories":["aliens"]}}}`,
		"bad grid size":         `{"challenge":{"image":{"grid_size":5}}}`,
		"bad text length":       `{"challenge":{"text":{"length":20}}}`,
		"bad text font":         `{"challenge":{"text":{"font":"comic-sans"}}}`,
		"bad audio language":    `{"challenge":{"audio":{"language":"xx"}}}`,
		"bad threshold order":   `{"risk":{"thresholds":{"passive_approve":50,"monitor":40,"challenge":70,"strong":90}}}`,
		"threshold zero":        `{"risk":{"thresholds":{"passive_approve":0,"monitor":40,"challenge":70,"strong":90}}}`,
		"threshold above 100":   `{"risk":{"thresholds":{"passive_approve":20,"monitor":40,"challenge":70,"strong":101}}}`,
		"negative weight":       `{"risk":{"weight_overrides":{"ua.crawler":-1}}}`,
		"non http origin":       `{"origins":["ftp://example.com"]}`,
		"origin with path":      `{"origins":["https://example.com/app"]}`,
		"bad hostname":          `{"hostnames":["exa mple.com"]}`,
		"not an object":         `[1,2,3]`,
		"malformed json":        `{"widget":`,
	}
	for name, patch := range cases {
		if _, err := MergeConfig(base, []byte(patch)); err == nil {
			t.Errorf("%s: expected error for patch %s", name, patch)
		}
	}
}

func TestMergeConfigValidatedChanges(t *testing.T) {
	base := DefaultSiteConfig()
	// Valid changes to every section.
	patch := `{
		"widget":{"theme":"dark","size":"expanded","branding":false,"locale":"hi","colors":{"primary":"#112233","background":"#ffffff","text":"#111111","border":"#dddddd","muted":"#666666","success":"#00aa00","error":"#aa0000"},"font":"'Inter', sans-serif","radius":18,"logo":"https://cdn.example.com/logo.png","background":"linear-gradient(#fff,#eee)"},
		"challenge":{"passive_approval":false,"interactive_order":["image","audio"],"strong_order":["text"],"audio_alternative":true,"pow":{"difficulty":10},"arithmetic":{"operations":["add"],"difficulty":"hard"},"image":{"mode":"pairs","categories":["animals","food"],"grid_size":6,"max_attempts":5},"text":{"length":6,"font":"mono-bold","background":"dark","max_attempts":2},"audio":{"language":"hi","length":6,"max_attempts":2}},
		"risk":{"thresholds":{"passive_approve":10,"monitor":30,"challenge":60,"strong":80},"collectors":{"useragent":true,"headers":true,"browser":true,"session":true,"behavior":true,"network":true},"weight_overrides":{"ua.crawler":1.5,"browser.report":0}},
		"origins":["https://app.example.com","http://localhost:3000"],
		"hostnames":["app.example.com","localhost"]
	}`
	cfg, err := MergeConfig(base, []byte(patch))
	if err != nil {
		t.Fatalf("valid patch rejected: %v", err)
	}
	if cfg.Widget.Theme != "dark" || cfg.Challenge.PoW.Difficulty != 10 || cfg.Risk.Thresholds.Strong != 80 ||
		len(cfg.Origins) != 2 || cfg.Risk.WeightOverrides["browser.report"] != 0 || cfg.Risk.WeightOverrides["ua.crawler"] != 1.5 {
		t.Fatalf("patch values not applied: %+v", cfg)
	}
	raw, err := json.Marshal(cfg)
	if err != nil || !json.Valid(raw) {
		t.Fatalf("config does not marshal: %v", err)
	}
}

func TestChallengeStateTransitions(t *testing.T) {
	allowed := [][2]ChallengeState{
		{StateCreated, StateIssued},
		{StateIssued, StateVerifying},
		{StateVerifying, StateVerified},
		{StateVerifying, StateFailed},
		{StateFailed, StateVerifying},
		{StateFailed, StateExhausted},
		{StateIssued, StateExpired},
		{StateFailed, StateExpired},
		{StateCreated, StateExpired},
	}
	for _, p := range allowed {
		if !p[0].CanTransition(p[1]) {
			t.Errorf("%s -> %s should be allowed", p[0], p[1])
		}
	}
	denied := [][2]ChallengeState{
		{StateCreated, StateVerifying}, {StateCreated, StateVerified}, {StateIssued, StateVerified},
		{StateIssued, StateFailed}, {StateVerifying, StateVerifying}, {StateVerified, StateVerifying},
		{StateVerified, StateFailed}, {StateVerified, StateExpired}, {StateExhausted, StateVerifying},
		{StateExhausted, StateFailed}, {StateExpired, StateIssued}, {StateFailed, StateVerified},
	}
	for _, p := range denied {
		if p[0].CanTransition(p[1]) {
			t.Errorf("%s -> %s must be denied", p[0], p[1])
		}
	}
	for _, s := range []ChallengeState{StateVerified, StateExhausted, StateExpired} {
		if !s.Terminal() {
			t.Errorf("%s should be terminal", s)
		}
	}
	for _, s := range []ChallengeState{StateCreated, StateIssued, StateVerifying, StateFailed} {
		if s.Terminal() {
			t.Errorf("%s should not be terminal", s)
		}
	}
}

func TestOriginHelpersAndConfigStrings(t *testing.T) {
	cfg := DefaultSiteConfig()
	cfg.Origins = []string{"https://app.example.com"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	// Validating a malformed threshold config mentions the field.
	cfg.Risk.Thresholds = RiskThresholds{PassiveApprove: 20, Monitor: 20, Challenge: 70, Strong: 90}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "risk.thresholds") {
		t.Fatalf("expected threshold error, got %v", err)
	}
}

// FuzzMergeConfig ensures arbitrary config patches never panic and that any
// accepted config is always valid and JSON-marshalable.
func FuzzMergeConfig(f *testing.F) {
	base := DefaultSiteConfig()
	seeds := []string{
		`{}`, `{"widget":{"theme":"dark"}}`, `{"challenge":{"pow":{"difficulty":18}}}`,
		`{"risk":{"thresholds":{"passive_approve":20,"monitor":40,"challenge":70,"strong":90}}}`,
		`{"origins":["https://a.example"],"hostnames":["a.example"]}`, `null`, `[]`, `{"a":`, `{"widget":null}`,
		`{"widget":{"colors":{"primary":"#fff"}}}`, `{"risk":{"weight_overrides":{"a":1,"b":2}}}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, patch []byte) {
		cfg, err := MergeConfig(base, patch)
		if err != nil {
			return
		}
		if verr := cfg.Validate(); verr != nil {
			t.Fatalf("accepted config does not validate: %v", verr)
		}
		if b, merr := json.Marshal(cfg); merr != nil || !json.Valid(b) {
			t.Fatalf("accepted config does not marshal: %v", merr)
		}
	})
}

func TestForceChallengeValidation(t *testing.T) {
	cfg := DefaultSiteConfig()
	for _, v := range []string{"", "auto", ProviderPoW, ProviderArithmetic, ProviderImage, ProviderText, ProviderAudio} {
		cfg.Challenge.ForceChallenge = v
		cfg.Challenge.AudioAlternative = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("force_challenge=%q rejected: %v", v, err)
		}
	}
	cfg.Challenge.ForceChallenge = "video"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "force_challenge") {
		t.Fatalf("expected force_challenge validation error, got %v", err)
	}
	cfg.Challenge.ForceChallenge = ProviderAudio
	cfg.Challenge.AudioAlternative = false
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "audio_alternative") {
		t.Fatalf("audio force without audio alternative must fail, got %v", err)
	}
}

func TestImagePackValidation(t *testing.T) {
	cfg := DefaultSiteConfig()
	cfg.Challenge.Image.Packs = []string{"animals", "photos-cc0", "My_Pack-2"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid image packs rejected: %v", err)
	}
	for _, bad := range [][]string{
		{""},
		{"animals", "animals"},
		{"bad/slash"},
		{"has space"},
		{strings.Repeat("a", 41)},
		{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty"},
	} {
		cfg.Challenge.Image.Packs = bad
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "challenge.image.packs") {
			t.Fatalf("packs %v: expected challenge.image.packs validation error, got %v", bad, err)
		}
	}
}

func TestWidgetVerificationModeValidation(t *testing.T) {
	cfg := DefaultSiteConfig()
	if cfg.Widget.VerificationMode != "checkbox" {
		t.Fatalf("default verification mode = %q, want checkbox", cfg.Widget.VerificationMode)
	}
	for _, v := range []string{"checkbox", "inline"} {
		cfg.Widget.VerificationMode = v
		if err := cfg.Validate(); err != nil {
			t.Fatalf("verification_mode %q rejected: %v", v, err)
		}
	}
	for _, v := range []string{"", "popup", "modal"} {
		cfg.Widget.VerificationMode = v
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "widget.verification_mode") {
			t.Fatalf("verification_mode %q: expected validation error, got %v", v, err)
		}
	}
	// Merge patch accepts the customization and defaults it for older configs.
	merged, err := MergeConfig(DefaultSiteConfig(), []byte(`{"widget":{"verification_mode":"inline"}}`))
	if err != nil || merged.Widget.VerificationMode != "inline" {
		t.Fatalf("merge patch inline: %+v, %v", merged.Widget, err)
	}
	if _, err := MergeConfig(DefaultSiteConfig(), []byte(`{"widget":{"verification_mode":"bogus"}}`)); err == nil {
		t.Fatal("expected bogus verification_mode merge patch to fail")
	}
}

func TestCognitiveConfigValidation(t *testing.T) {
	cfg := DefaultSiteConfig()
	if cfg.Challenge.Cognitive.Chain != 1 || len(cfg.Challenge.StrongOrder) == 0 || cfg.Challenge.StrongOrder[0] != ProviderCognitive {
		t.Fatalf("default cognitive/strong order = %+v / %v", cfg.Challenge.Cognitive, cfg.Challenge.StrongOrder)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, patch := range []string{
		`{"challenge":{"cognitive":{"chain":3}}}`,
		`{"challenge":{"cognitive":{"families":["unknown"]}}}`,
		`{"challenge":{"cognitive":{"families":["path_trace","path_trace"]}}}`,
		`{"challenge":{"cognitive":{"max_attempts":0}}}`,
		`{"challenge":{"force_challenge":"cognitive","audio_alternative":true}}`,
	} {
		merged, err := MergeConfig(DefaultSiteConfig(), []byte(patch))
		if strings.Contains(patch, "force_challenge") {
			if err != nil {
				t.Fatalf("valid cognitive force patch rejected: %v", err)
			}
			if err := merged.Validate(); err != nil {
				t.Fatalf("valid cognitive force patch rejected: %v", err)
			}
			continue
		}
		if err == nil && merged.Validate() == nil {
			t.Fatalf("invalid patch accepted: %s", patch)
		}
	}
	merged, err := MergeConfig(DefaultSiteConfig(), []byte(`{"challenge":{"cognitive":{"families":["hidden_clicks","rotate_match","click_order","dot_count","block_fit","path_trace","slider_fit","sequence_recall"],"chain":2,"max_attempts":4}}}`))
	if err != nil || merged.Validate() != nil || merged.Challenge.Cognitive.Chain != 2 || len(merged.Challenge.Cognitive.Families) != 8 {
		t.Fatalf("valid cognitive patch = %+v, %v", merged.Challenge.Cognitive, err)
	}
	tooMany := DefaultSiteConfig()
	tooMany.Challenge.Cognitive.Families = []string{"hidden_clicks", "path_trace", "rotate_match", "click_order", "dot_count", "block_fit", "slider_fit", "sequence_recall", "path_trace"}
	if err := tooMany.Validate(); err == nil {
		t.Fatal("cognitive families over max entries accepted")
	}
	dup := DefaultSiteConfig()
	dup.Challenge.Cognitive.Families = []string{"sequence_recall", "sequence_recall"}
	if err := dup.Validate(); err == nil {
		t.Fatal("duplicate sequence_recall family accepted")
	}
}
