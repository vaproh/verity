package cognitive

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/png"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

const pngPrefix = "data:image/png;base64,"

func createForTest(t *testing.T, p *Provider, cfg domain.CognitiveConfig) (*providers.CreateResult, publicPayload, secretPayload, []byte, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := p.Create(ctx, providers.CreateInput{
		ChallengeID: "ch-test",
		Config:      domain.ChallengeConfig{Cognitive: cfg},
	})
	if err != nil {
		t.Fatalf("Create(%+v): %v", cfg, err)
	}
	if res == nil {
		t.Fatalf("Create(%+v) returned nil result", cfg)
	}
	pubRaw, err := json.Marshal(res.Public)
	if err != nil {
		t.Fatalf("marshal public: %v", err)
	}
	secRaw, err := json.Marshal(res.Secret)
	if err != nil {
		t.Fatalf("marshal secret: %v", err)
	}
	var pub publicPayload
	if err := json.Unmarshal(pubRaw, &pub); err != nil {
		t.Fatalf("unmarshal public payload: %v (%s)", err, pubRaw)
	}
	var sec secretPayload
	if err := json.Unmarshal(secRaw, &sec); err != nil {
		t.Fatalf("unmarshal secret payload: %v (%s)", err, secRaw)
	}
	return res, pub, sec, secRaw, pubRaw
}

func verifyRaw(t *testing.T, p *Provider, secret []byte, answer []byte) providers.VerifyResult {
	t.Helper()
	vr, err := p.Verify(context.Background(), providers.VerifyInput{
		Challenge: &domain.Challenge{Payload: secret},
		Answer:    answer,
	})
	if err != nil {
		t.Fatalf("Verify returned error for answer %s: %v", answer, err)
	}
	return vr
}

func decodeDataURI(t *testing.T, uri string, wantW, wantH int) []byte {
	t.Helper()
	if !strings.HasPrefix(uri, pngPrefix) {
		t.Fatalf("image URI missing data PNG prefix: %.40q", uri)
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, pngPrefix))
	if err != nil {
		t.Fatalf("decode data URI base64: %v", err)
	}
	magic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	if len(data) < len(magic) || !bytes.Equal(data[:len(magic)], magic) {
		t.Fatalf("image is not a PNG (magic mismatch)")
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("png.DecodeConfig: %v", err)
	}
	if cfg.Width != wantW || cfg.Height != wantH {
		t.Fatalf("image dimensions = %dx%d, want %dx%d", cfg.Width, cfg.Height, wantW, wantH)
	}
	if _, err := png.Decode(bytes.NewReader(data)); err != nil {
		t.Fatalf("png.Decode: %v", err)
	}
	if len(data) > 120*1024 {
		t.Errorf("PNG too large: %d bytes", len(data))
	}
	return data
}

func decodePNGImage(t *testing.T, uri string) *image.RGBA {
	t.Helper()
	if !strings.HasPrefix(uri, pngPrefix) {
		t.Fatalf("image URI missing data PNG prefix")
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, pngPrefix))
	if err != nil {
		t.Fatalf("decode data URI base64: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("png.Decode: %v", err)
	}
	b := img.Bounds()
	out := image.NewRGBA(image.Rect(0, 0, b.Dx(), b.Dy()))
	draw.Draw(out, out.Bounds(), img, b.Min, draw.Src)
	return out
}

func checkPublicSafety(t *testing.T, pubRaw []byte) {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal(pubRaw, &top); err != nil {
		t.Fatalf("public is not an object: %v", err)
	}
	if len(top) != 1 || top["steps"] == nil {
		t.Fatalf("public top-level keys = %v, want only steps", top)
	}
	var steps []map[string]json.RawMessage
	if err := json.Unmarshal(top["steps"], &steps); err != nil {
		t.Fatalf("public steps: %v", err)
	}
	allowed := map[string]bool{
		"family": true, "kind": true, "prompt": true,
		"reference": true, "image": true, "width": true, "height": true,
	}
	for i, step := range steps {
		for k := range step {
			if !allowed[k] {
				t.Fatalf("public step %d has unexpected/leaky key %q", i, k)
			}
		}
	}
	checkNoLeakKeys(t, pubRaw)
}

func checkNoLeakKeys(t *testing.T, raw []byte) {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal public for leak scan: %v", err)
	}
	forbidden := map[string]bool{
		"targets": true, "target": true, "angle": true, "tolerance": true,
		"answer": true, "points": true, "secret": true,
	}
	var walk func(any, string)
	walk = func(x any, path string) {
		switch y := x.(type) {
		case map[string]any:
			for k, val := range y {
				if forbidden[k] {
					t.Fatalf("public payload leaks key %q at %s", k, path)
				}
				walk(val, path+"."+k)
			}
		case []any:
			for i, val := range y {
				walk(val, fmt.Sprintf("%s[%d]", path, i))
			}
		}
	}
	walk(v, "$")
}

func buildAnswer(sec secretPayload, modes ...string) []byte {
	steps := make([]map[string]any, 0, len(sec.Steps))
	for i, st := range sec.Steps {
		mode := "correct"
		if i < len(modes) && modes[i] != "" {
			mode = modes[i]
		}
		switch st.Family {
		case familyHiddenClicks:
			if mode == "wrong" {
				pts := make([][2]float64, 0, len(st.Targets))
				for range st.Targets {
					pts = append(pts, [2]float64{0, 0})
				}
				steps = append(steps, map[string]any{"points": pts})
				continue
			}
			pts := make([][2]float64, 0, len(st.Targets))
			for _, target := range st.Targets {
				pts = append(pts, [2]float64{
					float64(target[0]) / float64(st.Width),
					float64(target[1]) / float64(st.Height),
				})
			}
			steps = append(steps, map[string]any{"points": pts})
		case familyPathTrace:
			if mode == "wrong" {
				steps = append(steps, map[string]any{
					"points": [][2]float64{{0, 0}},
				})
				continue
			}
			steps = append(steps, map[string]any{
				"points": [][2]float64{{
					float64(st.Target[0]) / float64(st.Width),
					float64(st.Target[1]) / float64(st.Height),
				}},
			})
		case familyRotateMatch:
			angle := float64(st.Angle)
			if mode == "wrong" {
				angle = math.Mod(angle+15, 360)
			}
			steps = append(steps, map[string]any{"angle": angle})
		}
	}
	raw, err := json.Marshal(map[string]any{"steps": steps})
	if err != nil {
		panic(err)
	}
	return raw
}

func verifySecretRaw(t *testing.T, p *Provider, sec secretPayload, answer []byte) providers.VerifyResult {
	t.Helper()
	secRaw, err := json.Marshal(sec)
	if err != nil {
		t.Fatalf("marshal secret: %v", err)
	}
	return verifyRaw(t, p, secRaw, answer)
}

func TestProviderTypeAndDefaults(t *testing.T) {
	p := New()
	if p.Type() != domain.ProviderCognitive {
		t.Fatalf("Type() = %q, want %q", p.Type(), domain.ProviderCognitive)
	}
	if p.Type() != "cognitive" {
		t.Fatalf("Type() = %q, want cognitive", p.Type())
	}

	res, pub, sec, _, pubRaw := createForTest(t, p, domain.CognitiveConfig{})
	if res.MaxAttempts != 3 {
		t.Fatalf("default MaxAttempts = %d, want 3", res.MaxAttempts)
	}
	if res.Difficulty != 0 {
		t.Fatalf("Difficulty = %d, want 0", res.Difficulty)
	}
	if len(pub.Steps) != 1 || len(sec.Steps) != 1 {
		t.Fatalf("default chain=1 yielded %d public/%d secret steps", len(pub.Steps), len(sec.Steps))
	}
	checkPublicSafety(t, pubRaw)

	res, _, _, _, _ = createForTest(t, p, domain.CognitiveConfig{
		Families:    []string{familyHiddenClicks},
		Chain:       0,
		MaxAttempts: 5,
	})
	if res.MaxAttempts != 5 {
		t.Fatalf("configured MaxAttempts = %d, want 5", res.MaxAttempts)
	}
	if res.Difficulty != 0 {
		t.Fatalf("Difficulty = %d, want 0", res.Difficulty)
	}

	res, _, sec, _, _ = createForTest(t, p, domain.CognitiveConfig{
		Families:    []string{familyHiddenClicks},
		Chain:       2,
		MaxAttempts: -1,
	})
	if res.MaxAttempts != 3 {
		t.Fatalf("MaxAttempts <=0 fallback = %d, want 3", res.MaxAttempts)
	}
	if len(sec.Steps) != 2 {
		t.Fatalf("single-family chain=2 steps = %d, want 2", len(sec.Steps))
	}
	if sec.Steps[0].Family != familyHiddenClicks || sec.Steps[1].Family != familyHiddenClicks {
		t.Fatalf("single-family chain=2 families = %q,%q", sec.Steps[0].Family, sec.Steps[1].Family)
	}

	_, _, sec, _, _ = createForTest(t, p, domain.CognitiveConfig{
		Chain: 2,
	})
	if len(sec.Steps) != 2 {
		t.Fatalf("chain=2 all-families steps = %d, want 2", len(sec.Steps))
	}
	if sec.Steps[0].Family == sec.Steps[1].Family {
		t.Fatalf("chain=2 with three families reused %q", sec.Steps[0].Family)
	}
}

func TestFamiliesSubset(t *testing.T) {
	p := New()
	cases := []struct {
		families []string
		chain    int
		want     []string
	}{
		{[]string{familyHiddenClicks}, 1, []string{familyHiddenClicks}},
		{[]string{familyPathTrace}, 1, []string{familyPathTrace}},
		{[]string{familyRotateMatch}, 1, []string{familyRotateMatch}},
	}
	for _, tc := range cases {
		for i := 0; i < 2; i++ {
			_, pub, sec, _, _ := createForTest(t, p, domain.CognitiveConfig{Families: tc.families, Chain: tc.chain})
			if len(pub.Steps) != len(tc.want) {
				t.Fatalf("families %v: steps = %d, want %d", tc.families, len(pub.Steps), len(tc.want))
			}
			for j, fam := range tc.want {
				if pub.Steps[j].Family != fam || sec.Steps[j].Family != fam {
					t.Fatalf("families %v: step %d = %q/%q, want %q", tc.families, j, pub.Steps[j].Family, sec.Steps[j].Family, fam)
				}
			}
		}
	}

	// Two configured families with chain=2 must use both, in some order.
	for i := 0; i < 5; i++ {
		_, pub, _, _, _ := createForTest(t, p, domain.CognitiveConfig{
			Families: []string{familyHiddenClicks, familyRotateMatch},
			Chain:    2,
		})
		if len(pub.Steps) != 2 {
			t.Fatalf("two-family chain=2 steps = %d", len(pub.Steps))
		}
		a, b := pub.Steps[0].Family, pub.Steps[1].Family
		if a == b {
			t.Fatalf("two-family chain=2 used %q twice", a)
		}
		if (a != familyHiddenClicks && a != familyRotateMatch) || (b != familyHiddenClicks && b != familyRotateMatch) {
			t.Fatalf("two-family chain=2 used unexpected families %q,%q", a, b)
		}
	}

	// Unknown families are ignored; empty result falls back to all three.
	for i := 0; i < 2; i++ {
		_, _, sec, _, _ := createForTest(t, p, domain.CognitiveConfig{
			Families: []string{"bogus"},
			Chain:    1,
		})
		if len(sec.Steps) != 1 || !validFamily(sec.Steps[0].Family) {
			t.Fatalf("unknown family fallback produced %+v", sec.Steps)
		}
	}
}

func TestCreateAndVerifyMany(t *testing.T) {
	p := New()
	families := []string{familyHiddenClicks, familyPathTrace, familyRotateMatch}
	for _, family := range families {
		for _, chain := range []int{1, 2} {
			name := fmt.Sprintf("%s_chain%d", family, chain)
			t.Run(name, func(t *testing.T) {
				count := 6
				if chain == 2 {
					count = 5
				}
				seenImages := map[string]bool{}
				seenAngles := map[int]bool{}
				for i := 0; i < count; i++ {
					res, pub, sec, secRaw, pubRaw := createForTest(t, p, domain.CognitiveConfig{
						Families:    []string{family},
						Chain:       chain,
						MaxAttempts: 4,
					})
					if res.MaxAttempts != 4 || res.Difficulty != 0 {
						t.Fatalf("result meta = attempts %d difficulty %d", res.MaxAttempts, res.Difficulty)
					}
					if len(pub.Steps) != chain || len(sec.Steps) != chain {
						t.Fatalf("steps = public %d secret %d, want %d", len(pub.Steps), len(sec.Steps), chain)
					}
					checkPublicSafety(t, pubRaw)
					for si, ps := range pub.Steps {
						ss := sec.Steps[si]
						if ps.Family != family || ss.Family != family {
							t.Fatalf("step %d families = %q/%q, want %q", si, ps.Family, ss.Family, family)
						}
						if ps.Prompt == "" {
							t.Fatalf("step %d empty prompt", si)
						}
						var img []byte
						switch family {
						case familyHiddenClicks:
							if ps.Kind != "points" || ps.Width != 420 || ps.Height != 300 {
								t.Fatalf("hidden_clicks public step = %+v", ps)
							}
							img = decodeDataURI(t, ps.Image, 420, 300)
							if len(ss.Targets) < 3 || len(ss.Targets) > 10 {
								t.Fatalf("hidden_clicks targets = %d, want 3..10", len(ss.Targets))
							}
							if !validTargets(ss.Targets, 420, 300) {
								t.Fatalf("invalid hidden_clicks targets %v", ss.Targets)
							}
							if ss.Width != 420 || ss.Height != 300 {
								t.Fatalf("hidden_clicks secret size = %dx%d", ss.Width, ss.Height)
							}
						case familyPathTrace:
							if ps.Kind != "point" || ps.Width != 420 || ps.Height != 300 {
								t.Fatalf("path_trace public step = %+v", ps)
							}
							if !strings.Contains(ps.Prompt, "Follow the ") || !strings.Contains(ps.Prompt, " line from START") {
								t.Fatalf("path_trace prompt = %q", ps.Prompt)
							}
							img = decodeDataURI(t, ps.Image, 420, 300)
							if ss.Target == nil {
								t.Fatalf("path_trace secret missing target")
							}
							if ss.Target[0] < 0 || ss.Target[0] >= 420 || ss.Target[1] < 0 || ss.Target[1] >= 300 {
								t.Fatalf("path_trace target out of bounds: %v", *ss.Target)
							}
							if ss.Width != 420 || ss.Height != 300 {
								t.Fatalf("path_trace secret size = %dx%d", ss.Width, ss.Height)
							}
							// Target color named in prompt must be one of the five.
							colorOK := false
							for _, tc := range tracePalette {
								if strings.Contains(ps.Prompt, "the "+tc.name+" line") {
									colorOK = true
								}
							}
							if !colorOK {
								t.Fatalf("path_trace prompt missing palette color: %q", ps.Prompt)
							}
						case familyRotateMatch:
							if ps.Kind != "rotate" || ps.Width != 320 || ps.Height != 260 {
								t.Fatalf("rotate_match public step = %+v", ps)
							}
							if ps.Reference == "" {
								t.Fatalf("rotate_match missing reference")
							}
							img = decodeDataURI(t, ps.Image, 320, 260)
							ref := decodeDataURI(t, ps.Reference, 320, 260)
							if bytes.Equal(img, ref) {
								t.Fatalf("rotate_match subject equals reference")
							}
							if ss.Angle < 0 || ss.Angle >= 360 {
								t.Fatalf("rotate_match angle = %d, want [0,359]", ss.Angle)
							}
							if ss.Tolerance != 7 {
								t.Fatalf("rotate_match tolerance = %d, want 7", ss.Tolerance)
							}
							seenAngles[ss.Angle] = true
						}
						if ss.Targets != nil && family != familyHiddenClicks {
							t.Fatalf("non-hidden secret includes targets")
						}
						if ss.Target != nil && family != familyPathTrace {
							t.Fatalf("non-path secret includes target")
						}
						if ss.Angle != 0 && family != familyRotateMatch {
							t.Fatalf("non-rotate secret includes angle")
						}
						key := string(img)
						seenImages[key] = true
					}

					// Correct answer for all steps must pass.
					vr := verifyRaw(t, p, secRaw, buildAnswer(sec))
					if !vr.Correct || vr.Reason != "ok" {
						t.Fatalf("correct answer rejected: %+v", vr)
					}

					// Wrong answers must be rejected as incorrect.
					wr := verifyRaw(t, p, secRaw, buildAnswer(sec, repeatMode("wrong", chain)...))
					if wr.Correct || wr.Reason != "incorrect" {
						t.Fatalf("wrong answer accepted: %+v", wr)
					}
				}
				if len(seenImages) < (count*chain)/2 {
					t.Fatalf("generated images not varied: %d unique out of %d puzzles", len(seenImages), count*chain)
				}
				if family == familyRotateMatch && chain == 1 && len(seenAngles) < 4 {
					t.Fatalf("rotate angles not varied: %d unique", len(seenAngles))
				}
			})
		}
	}
}

func repeatMode(mode string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = mode
	}
	return out
}

func TestNearToleranceAndWrongGenerated(t *testing.T) {
	p := New()

	t.Run("hidden_clicks", func(t *testing.T) {
		for i := 0; i < 4; i++ {
			_, _, sec, secRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyHiddenClicks}})
			st := sec.Steps[0]
			pts := make([][2]float64, 0, len(st.Targets))
			for j, target := range st.Targets {
				x, y := float64(target[0]), float64(target[1])
				if j == 0 {
					x += 15 // within 16px tolerance
				}
				pts = append(pts, [2]float64{x / float64(st.Width), y / float64(st.Height)})
			}
			answer, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"points": pts}}})
			if vr := verifyRaw(t, p, secRaw, answer); !vr.Correct || vr.Reason != "ok" {
				t.Fatalf("near-tolerance hidden_clicks rejected: %+v", vr)
			}
			// Duplicate / far points must fail.
			bad := make([][2]float64, len(st.Targets))
			answer, _ = json.Marshal(map[string]any{"steps": []map[string]any{{"points": bad}}})
			if vr := verifyRaw(t, p, secRaw, answer); vr.Correct || vr.Reason != "incorrect" {
				t.Fatalf("far hidden_clicks accepted: %+v", vr)
			}
			// Missing one point count must fail.
			short := make([][2]float64, 0, len(st.Targets)-1)
			for _, target := range st.Targets[:len(st.Targets)-1] {
				short = append(short, [2]float64{float64(target[0]) / float64(st.Width), float64(target[1]) / float64(st.Height)})
			}
			answer, _ = json.Marshal(map[string]any{"steps": []map[string]any{{"points": short}}})
			if vr := verifyRaw(t, p, secRaw, answer); vr.Correct || vr.Reason != "incorrect" {
				t.Fatalf("short hidden_clicks accepted: %+v", vr)
			}
		}
	})

	t.Run("path_trace", func(t *testing.T) {
		for i := 0; i < 4; i++ {
			_, _, sec, secRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyPathTrace}})
			st := sec.Steps[0]
			tx, ty := float64(st.Target[0]), float64(st.Target[1])
			near, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"points": [][2]float64{{
				tx / float64(st.Width), (ty + 25) / float64(st.Height),
			}}}}})
			if vr := verifyRaw(t, p, secRaw, near); !vr.Correct || vr.Reason != "ok" {
				t.Fatalf("near-tolerance path_trace rejected: %+v", vr)
			}
			far, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"points": [][2]float64{{
				tx / float64(st.Width), (ty + 28) / float64(st.Height),
			}}}}})
			if vr := verifyRaw(t, p, secRaw, far); vr.Correct || vr.Reason != "incorrect" {
				t.Fatalf("out-of-tolerance path_trace accepted: %+v", vr)
			}
		}
	})

	t.Run("rotate_match", func(t *testing.T) {
		for i := 0; i < 4; i++ {
			_, _, sec, secRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyRotateMatch}})
			angle := sec.Steps[0].Angle
			plus7, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"angle": (angle + 7) % 360}}})
			if vr := verifyRaw(t, p, secRaw, plus7); !vr.Correct || vr.Reason != "ok" {
				t.Fatalf("target+7 angle rejected: %+v", vr)
			}
			plus8, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"angle": (angle + 8) % 360}}})
			if vr := verifyRaw(t, p, secRaw, plus8); vr.Correct || vr.Reason != "incorrect" {
				t.Fatalf("target+8 angle accepted: %+v", vr)
			}
			minus7, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"angle": (angle - 7 + 360) % 360}}})
			if vr := verifyRaw(t, p, secRaw, minus7); !vr.Correct || vr.Reason != "ok" {
				t.Fatalf("target-7 angle rejected: %+v", vr)
			}
			wrapped, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"angle": angle - 360}}})
			if vr := verifyRaw(t, p, secRaw, wrapped); !vr.Correct || vr.Reason != "ok" {
				t.Fatalf("target-360 angle rejected (should normalize): %+v", vr)
			}
		}
	})
}

func TestVerificationHelpersBoundaries(t *testing.T) {
	// hidden_clicks exact 16px boundary and distinct matching.
	targets := [][2]int{{100, 100}, {200, 100}}
	if !matchHiddenClicks(targets, 420, 300, [][2]float64{
		{116.0 / 420, 100.0 / 300},
		{200.0 / 420, 100.0 / 300},
	}) {
		t.Fatal("hidden_clicks at exactly 16px offset should match")
	}
	if matchHiddenClicks(targets, 420, 300, [][2]float64{
		{116.1 / 420, 100.0 / 300},
		{200.0 / 420, 100.0 / 300},
	}) {
		t.Fatal("hidden_clicks at 16.1px offset should not match")
	}
	if matchHiddenClicks(targets, 420, 300, [][2]float64{
		{100.0 / 420, 100.0 / 300},
		{100.0 / 420, 100.0 / 300},
	}) {
		t.Fatal("two identical points cannot cover two targets 100px apart")
	}
	if !matchHiddenClicks(targets, 420, 300, [][2]float64{
		{100.0 / 420, 100.0 / 300},
		{200.0 / 420, 100.0 / 300},
	}) {
		t.Fatal("distinct exact points should match")
	}
	// Reversed order should still match.
	if !matchHiddenClicks(targets, 420, 300, [][2]float64{
		{200.0 / 420, 100.0 / 300},
		{100.0 / 420, 100.0 / 300},
	}) {
		t.Fatal("reversed exact points should match")
	}
	// Distinct points where one point lies between both targets and another
	// only covers one target must still find a perfect matching.
	if !matchHiddenClicks([][2]int{{100, 100}, {112, 100}}, 420, 300, [][2]float64{
		{106.0 / 420, 100.0 / 300},
		{112.0 / 420, 100.0 / 300},
	}) {
		t.Fatal("augmenting-path matching should succeed")
	}
	if matchHiddenClicks(targets, 420, 300, [][2]float64{
		{100.0 / 420, 100.0 / 300},
		{200.0 / 420, 100.0 / 300},
		{150.0 / 420, 150.0 / 300},
	}) {
		t.Fatal("extra point should fail hidden_clicks")
	}

	// path_trace exact 26px boundary.
	target := [2]int{200, 150}
	if !matchSinglePoint(target, 420, 300, [2]float64{200.0 / 420, 176.0 / 300}, 26) {
		t.Fatal("path_trace at 26px should match")
	}
	if matchSinglePoint(target, 420, 300, [2]float64{200.0 / 420, 176.1 / 300}, 26) {
		t.Fatal("path_trace at 26.1px should not match")
	}

	// rotate circular/wrap boundaries.
	angleCases := []struct {
		target, tol, answer float64
		want                bool
	}{
		{358, 7, 2, true},   // wrap distance 4
		{358, 7, 5, true},   // wrap distance 7
		{358, 7, 6, false},  // wrap distance 8
		{358, 7, 10, false}, // wrap distance 12
		{2, 7, 359, true},   // wrap distance 3
		{2, 7, 355, true},   // wrap distance 7
		{2, 7, 354, false},  // wrap distance 8
		{0, 7, 353, true},   // distance 7
		{0, 7, 352, false},  // distance 8
		{0, 7, 360, true},   // normalize to 0
		{0, 7, -1, true},    // normalize to 359, distance 1
		{100, 7, 107, true}, // exact 7
		{100, 7, 107.001, false},
		{100, 7, 93, true},
		{100, 7, 999, false}, // normalize 279, distance 179
	}
	for _, tc := range angleCases {
		if got := matchAngle(tc.target, tc.tol, tc.answer); got != tc.want {
			t.Errorf("matchAngle(%v,%v,%v) = %v, want %v", tc.target, tc.tol, tc.answer, got, tc.want)
		}
	}
	if normalizeAngle(-1) != 359 || normalizeAngle(360) != 0 || normalizeAngle(725) != 5 {
		t.Fatalf("normalizeAngle wrong: %v %v %v", normalizeAngle(-1), normalizeAngle(360), normalizeAngle(725))
	}
}

func TestMalformedAndStructuredErrors(t *testing.T) {
	p := New()
	_, _, secPath, secPathRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyPathTrace}})
	_, _, secRot, secRotRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyRotateMatch}})
	_, _, secHide, secHideRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyHiddenClicks}})

	if secPath.Steps[0].Target == nil || len(secRot.Steps) != 1 || len(secHide.Steps[0].Targets) < 3 {
		t.Fatalf("unexpected generated secrets")
	}

	malformed := []json.RawMessage{
		nil,
		json.RawMessage(""),
		json.RawMessage("   "),
		json.RawMessage("not json"),
		json.RawMessage("null"),
		json.RawMessage("[]"),
		json.RawMessage(`"hello"`),
		json.RawMessage("{}"),
		json.RawMessage(`{"steps":null}`),
		json.RawMessage(`{"steps":{}}`),
		json.RawMessage(`{"steps":[]}`),
		json.RawMessage(`{"steps":[{}]}`),
		json.RawMessage(`{"steps":[{"angle":10}]}`),
		json.RawMessage(`{"steps":[{"points":null}]}`),
		json.RawMessage(`{"steps":[{"points":{}}]}`),
		json.RawMessage(`{"steps":[{"points":"nope"}]}`),
		json.RawMessage(`{"steps":[{"points":[null]}]}`),
		json.RawMessage(`{"steps":[{"points":[[0.5]]}]}`),
		json.RawMessage(`{"steps":[{"points":[[0.5,0.5,0.5]]}]}`),
		json.RawMessage(`{"steps":[{"points":[["0.5",0.5]]}]}`),
		json.RawMessage(`{"steps":[{"points":[[null,0.5]]}]}`),
		json.RawMessage(`{"steps":[{"points":[[0.5,null]]}]}`),
		json.RawMessage(`{"steps":[{"points":[[2,0.5]]}]}`),
		json.RawMessage(`{"steps":[{"points":[[-0.1,0.5]]}]}`),
		json.RawMessage(`{"steps":[{"points":[[0.5,1.1]]}]}`),
		json.RawMessage(`{"steps":[{"points":[[0.5,0.5]]}]} trailing`),
		json.RawMessage(`{"steps":[{"points":[[0.5,0.5]],"angle":20}]}`),
		json.RawMessage(`{"steps":[null]}`),
		json.RawMessage(`{"steps":[[]]}`),
		json.RawMessage(`{"steps":[{"points":[[0.5,0.5]]},{"points":[[0.5,0.5]]}]}`),
	}
	for _, ans := range malformed {
		vr := verifyRaw(t, p, secPathRaw, ans)
		if vr.Correct || vr.Reason != "malformed" {
			t.Errorf("path_trace malformed answer %s -> %+v, want malformed", ans, vr)
		}
	}

	// Empty/extra point counts are well-formed but incorrect.
	for _, ans := range []string{
		`{"steps":[{"points":[]}]}`,
		`{"steps":[{"points":[[0.5,0.5],[0.6,0.6]]}]}`,
	} {
		vr := verifyRaw(t, p, secPathRaw, []byte(ans))
		if vr.Correct || vr.Reason != "incorrect" {
			t.Errorf("path_trace wrong count %s -> %+v, want incorrect", ans, vr)
		}
	}

	rotateMalformed := []string{
		`{"steps":[]}`,
		`{"steps":[{}]}`,
		`{"steps":[{"points":[[0.5,0.5]]}]}`,
		`{"steps":[{"angle":null}]}`,
		`{"steps":[{"angle":"45"}]}`,
		`{"steps":[{"angle":true}]}`,
		`{"steps":[{"angle":[45]}]}`,
		`{"steps":[{"angle":1e999}]}`,
		`{"steps":[{"angle":45,"points":[]}]}`,
		`{"steps":[{"angle":45},{"angle":45}]}`,
	}
	for _, ans := range rotateMalformed {
		vr := verifyRaw(t, p, secRotRaw, []byte(ans))
		if vr.Correct || vr.Reason != "malformed" {
			t.Errorf("rotate malformed answer %s -> %+v, want malformed", ans, vr)
		}
	}

	hideMalformed := []string{
		`{"steps":[{"angle":10}]}`,
		`{"steps":[{"points":[[0.5,0.5,0.5]]}]}`,
		`{"steps":[{"points":[[0,0]],"angle":10}]}`,
	}
	for _, ans := range hideMalformed {
		vr := verifyRaw(t, p, secHideRaw, []byte(ans))
		if vr.Correct || vr.Reason != "malformed" {
			t.Errorf("hidden_clicks malformed answer %s -> %+v, want malformed", ans, vr)
		}
	}
	for _, ans := range []string{
		`{"steps":[{"points":[[0.5,0.5]]}]}`,
		`{"steps":[{"points":[]}]}`,
	} {
		vr := verifyRaw(t, p, secHideRaw, []byte(ans))
		if vr.Correct || vr.Reason != "incorrect" {
			t.Errorf("hidden_clicks wrong count %s -> %+v, want incorrect", ans, vr)
		}
	}

	// Malformed secrets return an error rather than panicking.
	for _, secret := range [][]byte{
		nil,
		[]byte("nope"),
		[]byte("null"),
		[]byte("[]"),
		[]byte("{}"),
		[]byte(`{"steps":[]}`),
		[]byte(`{"steps":[{"family":"unknown"}]}`),
		[]byte(`{"steps":[{"family":"path_trace"}]}`),
		[]byte(`{"steps":[{"family":"hidden_clicks","targets":[],"width":420,"height":300}]}`),
		[]byte(`{"steps":[{"family":"rotate_match","angle":10,"tolerance":-1}]}`),
	} {
		_, err := p.Verify(context.Background(), providers.VerifyInput{
			Challenge: &domain.Challenge{Payload: secret},
			Answer:    []byte(`{"steps":[{"points":[[0.5,0.5]]}]}`),
		})
		if err == nil {
			t.Errorf("Verify with malformed secret %s returned nil error", secret)
		}
	}
	if _, err := p.Verify(context.Background(), providers.VerifyInput{}); err == nil {
		t.Error("Verify with nil challenge returned nil error")
	}
}

func TestChainRequiresAllSteps(t *testing.T) {
	p := New()
	_, _, sec, secRaw, _ := createForTest(t, p, domain.CognitiveConfig{
		Chain: 2,
	})
	if len(sec.Steps) != 2 {
		t.Fatalf("setup: got %d steps", len(sec.Steps))
	}

	// Only first step.
	buildN := func(n int, modes ...string) []byte {
		steps := make([]map[string]any, 0, n)
		for i := 0; i < n; i++ {
			st := sec.Steps[i]
			mode := "correct"
			if i < len(modes) {
				mode = modes[i]
			}
			switch st.Family {
			case familyHiddenClicks:
				pts := make([][2]float64, 0, len(st.Targets))
				if mode == "wrong" {
					for range st.Targets {
						pts = append(pts, [2]float64{0, 0})
					}
				} else {
					for _, tgt := range st.Targets {
						pts = append(pts, [2]float64{float64(tgt[0]) / float64(st.Width), float64(tgt[1]) / float64(st.Height)})
					}
				}
				steps = append(steps, map[string]any{"points": pts})
			case familyPathTrace:
				var pt [2]float64
				if mode != "wrong" {
					pt = [2]float64{float64(st.Target[0]) / float64(st.Width), float64(st.Target[1]) / float64(st.Height)}
				}
				steps = append(steps, map[string]any{"points": [][2]float64{pt}})
			case familyRotateMatch:
				a := float64(st.Angle)
				if mode == "wrong" {
					a = math.Mod(a+15, 360)
				}
				steps = append(steps, map[string]any{"angle": a})
			}
		}
		raw, _ := json.Marshal(map[string]any{"steps": steps})
		return raw
	}

	if vr := verifyRaw(t, p, secRaw, buildN(1)); vr.Correct || vr.Reason != "malformed" {
		t.Fatalf("one-of-two steps -> %+v, want malformed", vr)
	}
	if vr := verifyRaw(t, p, secRaw, buildN(2, "correct", "wrong")); vr.Correct || vr.Reason != "incorrect" {
		t.Fatalf("first correct/second wrong -> %+v, want incorrect", vr)
	}
	if vr := verifyRaw(t, p, secRaw, buildN(2, "wrong", "correct")); vr.Correct || vr.Reason != "incorrect" {
		t.Fatalf("first wrong/second correct -> %+v, want incorrect", vr)
	}
	if vr := verifyRaw(t, p, secRaw, buildN(2)); !vr.Correct || vr.Reason != "ok" {
		t.Fatalf("both correct -> %+v, want ok", vr)
	}

	// Three steps supplied for a two-step chain is malformed.
	raw, _ := json.Marshal(map[string]any{"steps": []map[string]any{
		{"points": [][2]float64{{0, 0}}},
		{"points": [][2]float64{{0, 0}}},
		{"points": [][2]float64{{0, 0}}},
	}})
	if vr := verifyRaw(t, p, secRaw, raw); vr.Correct || vr.Reason != "malformed" {
		t.Fatalf("three steps for chain=2 -> %+v, want malformed", vr)
	}
}

func TestRotateImageClockwiseConvention(t *testing.T) {
	src := image.NewRGBA(image.Rect(0, 0, 64, 64))
	bg := rgb(0xF0, 0xF0, 0xF0)
	for i := 0; i < len(src.Pix); i += 4 {
		src.Pix[i], src.Pix[i+1], src.Pix[i+2], src.Pix[i+3] = bg.R, bg.G, bg.B, 255
	}
	// A red block to the right of center must move below center after 90deg CW.
	for y := 28; y < 36; y++ {
		for x := 44; x < 52; x++ {
			i := src.PixOffset(x, y)
			src.Pix[i], src.Pix[i+1], src.Pix[i+2], src.Pix[i+3] = 255, 0, 0, 255
		}
	}
	out := rotateImageCW(src, 90)
	redAt := func(bx, by int) int {
		n := 0
		for y := by; y < by+8; y++ {
			for x := bx; x < bx+8; x++ {
				i := out.PixOffset(x, y)
				if out.Pix[i] > 128 && out.Pix[i+1] < 128 {
					n++
				}
			}
		}
		return n
	}
	if bottom := redAt(28, 44); bottom < 40 {
		t.Fatalf("rotated red block not below center: only %d red pixels", bottom)
	}
	if top := redAt(28, 12); top > 0 {
		t.Fatalf("rotated red block unexpectedly above center: %d red pixels", top)
	}
}

func TestRotateMatchAngleDirection(t *testing.T) {
	p := New()
	for i := 0; i < 3; i++ {
		_, pub, sec, _, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyRotateMatch}})
		ref := decodePNGImage(t, pub.Steps[0].Reference)
		subject := decodePNGImage(t, pub.Steps[0].Image)
		angle := float64(sec.Steps[0].Angle)
		rotated := rotateImageCW(subject, angle)
		var diff float64
		for y := 0; y < ref.Bounds().Dy(); y++ {
			for x := 0; x < ref.Bounds().Dx(); x++ {
				ri := ref.PixOffset(x, y)
				si := rotated.PixOffset(x, y)
				for c := 0; c < 3; c++ {
					diff += math.Abs(float64(ref.Pix[ri+c]) - float64(rotated.Pix[si+c]))
				}
			}
		}
		mean := diff / float64(3*ref.Bounds().Dx()*ref.Bounds().Dy())
		if mean > 5 {
			t.Fatalf("iteration %d: rotating subject clockwise by secret angle %v differs from reference, mean channel diff %.2f", i, angle, mean)
		}
	}
}

func TestContextCancellation(t *testing.T) {
	p := New()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Create(ctx, providers.CreateInput{Config: domain.ChallengeConfig{Cognitive: domain.CognitiveConfig{}}}); err == nil {
		t.Fatal("Create with canceled context returned nil error")
	}
	secRaw, _ := json.Marshal(secretPayload{Steps: []secretStep{{
		Family: familyRotateMatch, Angle: 100, Tolerance: 7,
	}}})
	if _, err := p.Verify(ctx, providers.VerifyInput{
		Challenge: &domain.Challenge{Payload: secRaw},
		Answer:    []byte(`{"steps":[{"angle":100}]}`),
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Verify with canceled context error = %v, want context.Canceled", err)
	}
}

func TestConcurrentCreateAndVerify(t *testing.T) {
	p := New()
	ctx := context.Background()
	families := []string{familyHiddenClicks, familyPathTrace, familyRotateMatch}
	const goroutines = 6
	const perGoroutine = 2

	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*perGoroutine)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				fam := families[(g+i)%len(families)]
				cfg := domain.CognitiveConfig{
					Families: []string{fam},
					Chain:    1 + (g+i)%2,
				}
				res, err := p.Create(ctx, providers.CreateInput{
					Config: domain.ChallengeConfig{Cognitive: cfg},
				})
				if err != nil {
					errCh <- fmt.Errorf("concurrent Create(%s): %w", fam, err)
					return
				}
				secRaw, err := json.Marshal(res.Secret)
				if err != nil {
					errCh <- fmt.Errorf("marshal secret: %w", err)
					return
				}
				var sec secretPayload
				if err := json.Unmarshal(secRaw, &sec); err != nil {
					errCh <- fmt.Errorf("decode secret: %w", err)
					return
				}
				ans := buildAnswer(sec)
				vr, err := p.Verify(ctx, providers.VerifyInput{
					Challenge: &domain.Challenge{Payload: secRaw, Provider: domain.ProviderCognitive},
					Answer:    ans,
				})
				if err != nil {
					errCh <- fmt.Errorf("concurrent Verify: %w", err)
					return
				}
				if !vr.Correct || vr.Reason != "ok" {
					errCh <- fmt.Errorf("concurrent Verify rejected correct answer: %+v", vr)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
