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
		"reference": true, "image": true, "piece": true,
		"width": true, "height": true,
		"piece_width": true, "piece_height": true,
		"options":   true,
		"grid_rows": true, "grid_cols": true,
		"sequence_length": true, "duration_ms": true,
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
		"answer": true, "points": true, "secret": true, "count": true,
		"choice": true, "option_count": true, "sequence": true,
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
		case familyClickOrder:
			pts := make([][2]float64, 0, len(st.Targets))
			for _, target := range st.Targets {
				if mode == "wrong" {
					pts = append(pts, [2]float64{0, 0})
					continue
				}
				pts = append(pts, [2]float64{
					float64(target[0]) / float64(st.Width),
					float64(target[1]) / float64(st.Height),
				})
			}
			steps = append(steps, map[string]any{"points": pts})
		case familyDotCount:
			n := 0
			if st.Count != nil {
				n = *st.Count
			}
			if mode == "wrong" {
				n++
			}
			steps = append(steps, map[string]any{"count": n})
		case familyBlockFit:
			c := 0
			if st.Choice != nil {
				c = *st.Choice
			}
			if mode == "wrong" {
				n := st.OptionCount
				if n <= 0 {
					n = defaultBlockFitOptions
				}
				c = (c + 1) % n
			}
			steps = append(steps, map[string]any{"choice": c})
		case familySliderFit:
			x := 0.0
			if st.Target != nil {
				x = float64(st.Target[0]) / float64(st.Width)
			}
			if mode == "wrong" {
				x = math.Min(1, (float64(st.Target[0])+40)/float64(st.Width))
			}
			steps = append(steps, map[string]any{"x": x})
		case familySequenceRecall:
			seq := append([]int(nil), st.Sequence...)
			if mode == "wrong" {
				seq = append([]int(nil), seq...)
				if len(seq) >= 2 {
					seq[0], seq[1] = seq[1], seq[0]
				}
			}
			steps = append(steps, map[string]any{"sequence": seq})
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
		{[]string{familyClickOrder}, 1, []string{familyClickOrder}},
		{[]string{familyDotCount}, 1, []string{familyDotCount}},
		{[]string{familyBlockFit}, 1, []string{familyBlockFit}},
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

	// Unknown families are ignored; empty result falls back to all six.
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
							if ps.Prompt != "Click every fully visible eye on the cats." {
								t.Fatalf("hidden_clicks prompt = %q", ps.Prompt)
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
							if !strings.Contains(ps.Prompt, "Follow the ") || !strings.Contains(ps.Prompt, "from the left to its end") {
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
							ref := decodeDataURI(t, ps.Reference, rotateRefWidth, rotateRefHeight)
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
			case familyClickOrder:
				pts := make([][2]float64, 0, len(st.Targets))
				for _, tgt := range st.Targets {
					if mode == "wrong" {
						pts = append(pts, [2]float64{0, 0})
						continue
					}
					pts = append(pts, [2]float64{float64(tgt[0]) / float64(st.Width), float64(tgt[1]) / float64(st.Height)})
				}
				steps = append(steps, map[string]any{"points": pts})
			case familyDotCount:
				n := 0
				if st.Count != nil {
					n = *st.Count
				}
				if mode == "wrong" {
					n++
				}
				steps = append(steps, map[string]any{"count": n})
			case familyBlockFit:
				c := 0
				if st.Choice != nil {
					c = *st.Choice
				}
				if mode == "wrong" {
					n := st.OptionCount
					if n <= 0 {
						n = defaultBlockFitOptions
					}
					c = (c + 1) % n
				}
				steps = append(steps, map[string]any{"choice": c})
			case familySliderFit:
				x := float64(st.Target[0]) / float64(st.Width)
				if mode == "wrong" {
					x = math.Min(1, (float64(st.Target[0])+40)/float64(st.Width))
				}
				steps = append(steps, map[string]any{"x": x})
			case familySequenceRecall:
				seq := append([]int(nil), st.Sequence...)
				if mode == "wrong" && len(seq) >= 2 {
					seq[0], seq[1] = seq[1], seq[0]
				}
				steps = append(steps, map[string]any{"sequence": seq})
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
		_, pub, sec, secRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyRotateMatch}})
		ref := decodePNGImage(t, pub.Steps[0].Reference)
		subject := decodePNGImage(t, pub.Steps[0].Image)
		if ref.Bounds().Dx() != rotateRefWidth || ref.Bounds().Dy() != rotateRefHeight {
			t.Fatalf("iteration %d: reference dims = %dx%d, want %dx%d",
				i, ref.Bounds().Dx(), ref.Bounds().Dy(), rotateRefWidth, rotateRefHeight)
		}
		if subject.Bounds().Dx() != rotateWidth || subject.Bounds().Dy() != rotateHeight {
			t.Fatalf("iteration %d: subject dims = %dx%d, want %dx%d",
				i, subject.Bounds().Dx(), subject.Bounds().Dy(), rotateWidth, rotateHeight)
		}
		if ref.Bounds().Dx() == subject.Bounds().Dx() || ref.Bounds().Dy() == subject.Bounds().Dy() {
			t.Fatalf("iteration %d: reference and subject dimensions do not differ", i)
		}
		angle := float64(sec.Steps[0].Angle)
		ok, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"angle": angle}}})
		if vr := verifyRaw(t, p, secRaw, ok); !vr.Correct || vr.Reason != "ok" {
			t.Fatalf("iteration %d: secret angle %v rejected: %+v", i, angle, vr)
		}
		bad, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"angle": angle + 8}}})
		if vr := verifyRaw(t, p, secRaw, bad); vr.Correct || vr.Reason != "incorrect" {
			t.Fatalf("iteration %d: angle+8 accepted: %+v", i, vr)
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
	families := allFamilies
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

func parseClickOrderPrompt(prompt string) (shape, direction string, ok bool) {
	const prefix = "Click the "
	if !strings.HasPrefix(prompt, prefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(prompt, prefix)
	idx := strings.Index(rest, " from ")
	if idx <= 0 {
		return "", "", false
	}
	plural := rest[:idx]
	direction = rest[idx+1:]
	shape = strings.TrimSuffix(plural, "s")
	if shape == plural {
		return "", "", false
	}
	if direction != "from smallest to largest." && direction != "from largest to smallest." {
		return "", "", false
	}
	return shape, direction, true
}

func parseDotCountPrompt(prompt string) (colorName, shape string, ok bool) {
	if !strings.HasPrefix(prompt, "How many ") || !strings.HasSuffix(prompt, " are visible?") {
		return "", "", false
	}
	middle := strings.TrimSuffix(strings.TrimPrefix(prompt, "How many "), " are visible?")
	parts := strings.Fields(middle)
	if len(parts) != 2 {
		return "", "", false
	}
	shape = strings.TrimSuffix(parts[1], "s")
	if shape == parts[1] {
		return "", "", false
	}
	return parts[0], shape, true
}

func containsASCIIDigit(s string) bool {
	for _, r := range s {
		if r >= '0' && r <= '9' {
			return true
		}
	}
	return false
}

func validShapeName(kind string) bool {
	for _, k := range shapeKinds {
		if k == kind {
			return true
		}
	}
	return false
}

func validColorName(name string) bool {
	for _, c := range namedShapeColors {
		if c.name == name {
			return true
		}
	}
	return false
}

func TestNewFamiliesCreateAndVerify(t *testing.T) {
	p := New()
	for _, family := range []string{familyClickOrder, familyDotCount, familyBlockFit} {
		for _, chain := range []int{1, 2} {
			t.Run(fmt.Sprintf("%s_chain%d", family, chain), func(t *testing.T) {
				const count = 1
				seenImages := map[string]bool{}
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
						img := decodeDataURI(t, ps.Image, 420, 300)
						seenImages[string(img)] = true
						switch family {
						case familyClickOrder:
							if ps.Kind != "order" || ps.Width != 420 || ps.Height != 300 {
								t.Fatalf("click_order public step = %+v", ps)
							}
							if len(ps.Options) != 0 || ps.Reference != "" {
								t.Fatalf("click_order has unexpected public fields: %+v", ps)
							}
							if len(ss.Targets) < 5 || len(ss.Targets) > 7 {
								t.Fatalf("click_order targets = %d, want 5..7", len(ss.Targets))
							}
							if !validClickOrderTargets(ss.Targets, 420, 300) {
								t.Fatalf("invalid click_order targets %v", ss.Targets)
							}
							if ss.Width != 420 || ss.Height != 300 {
								t.Fatalf("click_order secret size = %dx%d", ss.Width, ss.Height)
							}
							if ss.Target != nil || ss.Count != nil || ss.Choice != nil || ss.Angle != 0 || ss.Tolerance != 0 {
								t.Fatalf("click_order secret has unexpected fields: %+v", ss)
							}
							if containsASCIIDigit(ps.Prompt) {
								t.Fatalf("click_order prompt leaks digits: %q", ps.Prompt)
							}
							shape, _, ok := parseClickOrderPrompt(ps.Prompt)
							if !ok || !validShapeName(shape) {
								t.Fatalf("click_order prompt malformed: %q", ps.Prompt)
							}
						case familyDotCount:
							if ps.Kind != "count" || ps.Width != 420 || ps.Height != 300 {
								t.Fatalf("dot_count public step = %+v", ps)
							}
							if len(ps.Options) != 0 || ps.Reference != "" {
								t.Fatalf("dot_count has unexpected public fields: %+v", ps)
							}
							if ss.Count == nil || *ss.Count < 3 || *ss.Count > 8 {
								t.Fatalf("dot_count secret count = %v, want 3..8", ss.Count)
							}
							if ss.Width != 420 || ss.Height != 300 {
								t.Fatalf("dot_count secret size = %dx%d", ss.Width, ss.Height)
							}
							if ss.Targets != nil || ss.Target != nil || ss.Choice != nil || ss.Angle != 0 || ss.Tolerance != 0 {
								t.Fatalf("dot_count secret has unexpected fields: %+v", ss)
							}
							if containsASCIIDigit(ps.Prompt) {
								t.Fatalf("dot_count prompt leaks digits: %q", ps.Prompt)
							}
							colorName, shape, ok := parseDotCountPrompt(ps.Prompt)
							if !ok || !validColorName(colorName) || !validShapeName(shape) {
								t.Fatalf("dot_count prompt malformed: %q", ps.Prompt)
							}
						case familyBlockFit:
							if ps.Kind != "choose" || ps.Width != 420 || ps.Height != 300 {
								t.Fatalf("block_fit public step = %+v", ps)
							}
							if ps.Prompt != "Which tile completes the pattern?" {
								t.Fatalf("block_fit prompt = %q", ps.Prompt)
							}
							if ps.Reference != "" {
								t.Fatalf("block_fit unexpected reference")
							}
							if len(ps.Options) != defaultBlockFitOptions {
								t.Fatalf("block_fit options = %d, want %d", len(ps.Options), defaultBlockFitOptions)
							}
							uniq := map[string]bool{}
							for _, opt := range ps.Options {
								decodeDataURI(t, opt, 84, 84)
								if uniq[opt] {
									t.Fatalf("block_fit duplicate option image")
								}
								uniq[opt] = true
							}
							if ss.Choice == nil || *ss.Choice < 0 || *ss.Choice >= defaultBlockFitOptions {
								t.Fatalf("block_fit secret choice = %v", ss.Choice)
							}
							if ss.OptionCount != defaultBlockFitOptions {
								t.Fatalf("block_fit secret option_count = %d", ss.OptionCount)
							}
							if ss.Targets != nil || ss.Target != nil || ss.Count != nil || ss.Width != 0 || ss.Height != 0 || ss.Angle != 0 || ss.Tolerance != 0 {
								t.Fatalf("block_fit secret has unexpected fields: %+v", ss)
							}
						}
					}

					if vr := verifyRaw(t, p, secRaw, buildAnswer(sec)); !vr.Correct || vr.Reason != "ok" {
						t.Fatalf("correct answer rejected: %+v", vr)
					}
					if wr := verifyRaw(t, p, secRaw, buildAnswer(sec, repeatMode("wrong", chain)...)); wr.Correct || wr.Reason != "incorrect" {
						t.Fatalf("wrong answer accepted: %+v", wr)
					}
				}
				if len(seenImages) < (count*chain)/2 {
					t.Fatalf("generated images not varied: %d unique out of %d puzzles", len(seenImages), count*chain)
				}
			})
		}
	}
}

func TestNewFamiliesVariety(t *testing.T) {
	p := New()
	const perFamily = 20 // 60 new-family puzzles in total.

	t.Run("click_order", func(t *testing.T) {
		shapes := map[string]bool{}
		dirs := map[string]bool{}
		counts := map[int]bool{}
		prompts := map[string]bool{}
		images := map[string]bool{}
		for i := 0; i < perFamily; i++ {
			_, pub, sec, _, pubRaw := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyClickOrder}})
			checkPublicSafety(t, pubRaw)
			st := sec.Steps[0]
			if len(st.Targets) < 5 || len(st.Targets) > 7 {
				t.Fatalf("click_order targets = %d, want 5..7", len(st.Targets))
			}
			counts[len(st.Targets)] = true
			prompts[pub.Steps[0].Prompt] = true
			images[pub.Steps[0].Image] = true
			shape, dir, ok := parseClickOrderPrompt(pub.Steps[0].Prompt)
			if !ok || !validShapeName(shape) {
				t.Fatalf("malformed click_order prompt: %q", pub.Steps[0].Prompt)
			}
			shapes[shape] = true
			dirs[dir] = true
		}
		if len(shapes) < 3 {
			t.Fatalf("click_order target shapes not varied: %v", shapes)
		}
		if len(dirs) != 2 {
			t.Fatalf("click_order directions not varied: %v", dirs)
		}
		if len(counts) < 2 {
			t.Fatalf("click_order target counts not varied: %v", counts)
		}
		if len(prompts) < 4 {
			t.Fatalf("click_order prompts not varied: %d unique", len(prompts))
		}
		if len(images) < perFamily/2 {
			t.Fatalf("click_order images not varied: %d unique of %d", len(images), perFamily)
		}
	})

	t.Run("dot_count", func(t *testing.T) {
		colors := map[string]bool{}
		shapes := map[string]bool{}
		counts := map[int]bool{}
		prompts := map[string]bool{}
		images := map[string]bool{}
		for i := 0; i < perFamily; i++ {
			_, pub, sec, _, pubRaw := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyDotCount}})
			checkPublicSafety(t, pubRaw)
			st := sec.Steps[0]
			if st.Count == nil {
				t.Fatalf("dot_count missing count")
			}
			counts[*st.Count] = true
			prompts[pub.Steps[0].Prompt] = true
			images[pub.Steps[0].Image] = true
			colorName, shape, ok := parseDotCountPrompt(pub.Steps[0].Prompt)
			if !ok || !validColorName(colorName) || !validShapeName(shape) {
				t.Fatalf("malformed dot_count prompt: %q", pub.Steps[0].Prompt)
			}
			colors[colorName] = true
			shapes[shape] = true
		}
		if len(colors) < 4 {
			t.Fatalf("dot_count colors not varied: %v", colors)
		}
		if len(shapes) < 3 {
			t.Fatalf("dot_count shapes not varied: %v", shapes)
		}
		if len(counts) < 3 {
			t.Fatalf("dot_count counts not varied: %v", counts)
		}
		if len(prompts) < 8 {
			t.Fatalf("dot_count prompts not varied: %d unique", len(prompts))
		}
		if len(images) < perFamily/2 {
			t.Fatalf("dot_count images not varied: %d unique of %d", len(images), perFamily)
		}
	})

	t.Run("block_fit", func(t *testing.T) {
		choices := map[int]int{}
		correctTiles := map[string]bool{}
		matrixImages := map[string]bool{}
		allOptions := map[string]bool{}
		for i := 0; i < perFamily; i++ {
			_, pub, sec, _, pubRaw := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyBlockFit}})
			checkPublicSafety(t, pubRaw)
			st := sec.Steps[0]
			if st.Choice == nil {
				t.Fatalf("block_fit missing choice")
			}
			choice := *st.Choice
			if choice < 0 || choice >= defaultBlockFitOptions {
				t.Fatalf("block_fit choice out of range: %d", choice)
			}
			choices[choice]++
			opts := pub.Steps[0].Options
			if len(opts) != defaultBlockFitOptions {
				t.Fatalf("block_fit options = %d", len(opts))
			}
			uniq := map[string]bool{}
			for _, opt := range opts {
				if uniq[opt] {
					t.Fatalf("block_fit duplicate option within instance")
				}
				uniq[opt] = true
				allOptions[opt] = true
			}
			correctTiles[opts[choice]] = true
			matrixImages[pub.Steps[0].Image] = true
		}
		if len(choices) < 3 {
			t.Fatalf("block_fit choices not varied across %d creates: %v", perFamily, choices)
		}
		if len(correctTiles) < perFamily/2 {
			t.Fatalf("block_fit correct tile images not varied: %d unique", len(correctTiles))
		}
		if len(matrixImages) < perFamily/2 {
			t.Fatalf("block_fit matrix images not varied: %d unique", len(matrixImages))
		}
		if len(allOptions) < perFamily*2 {
			t.Fatalf("block_fit option images not varied: %d unique", len(allOptions))
		}
	})
}

func TestNewFamiliesStrictAnswersAndSecrets(t *testing.T) {
	p := New()
	_, _, secClick, secClickRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyClickOrder}})
	_, _, secDot, secDotRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyDotCount}})
	_, _, secBlock, secBlockRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyBlockFit}})
	if len(secClick.Steps) != 1 || len(secDot.Steps) != 1 || len(secBlock.Steps) != 1 {
		t.Fatal("unexpected generated secrets")
	}

	t.Run("click_order", func(t *testing.T) {
		st := secClick.Steps[0]
		exact := make([][2]float64, 0, len(st.Targets))
		edge := make([][2]float64, 0, len(st.Targets))
		far := make([][2]float64, 0, len(st.Targets))
		for i, target := range st.Targets {
			tx, ty := float64(target[0]), float64(target[1])
			exact = append(exact, [2]float64{tx / 420, ty / 300})
			dx, dy := tx, ty
			if i == 0 {
				dx += 18.0
			}
			edge = append(edge, [2]float64{dx / 420, dy / 300})
			dx2, dy2 := tx, ty
			if i == 0 {
				dx2 += 18.2
			}
			far = append(far, [2]float64{dx2 / 420, dy2 / 300})
		}
		mk := func(pts [][2]float64) []byte {
			raw, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"points": pts}}})
			return raw
		}
		if vr := verifyRaw(t, p, secClickRaw, mk(exact)); !vr.Correct || vr.Reason != "ok" {
			t.Fatalf("exact click_order rejected: %+v", vr)
		}
		if vr := verifyRaw(t, p, secClickRaw, mk(edge)); !vr.Correct || vr.Reason != "ok" {
			t.Fatalf("click_order at 18.0px rejected: %+v", vr)
		}
		if vr := verifyRaw(t, p, secClickRaw, mk(far)); vr.Correct || vr.Reason != "incorrect" {
			t.Fatalf("click_order at 18.2px accepted: %+v", vr)
		}
		reversed := make([][2]float64, len(exact))
		for i := range exact {
			reversed[i] = exact[len(exact)-1-i]
		}
		if vr := verifyRaw(t, p, secClickRaw, mk(reversed)); vr.Correct || vr.Reason != "incorrect" {
			t.Fatalf("click_order reversed order accepted: %+v", vr)
		}
		if vr := verifyRaw(t, p, secClickRaw, mk(exact[:len(exact)-1])); vr.Correct || vr.Reason != "incorrect" {
			t.Fatalf("click_order missing point accepted: %+v", vr)
		}
		if vr := verifyRaw(t, p, secClickRaw, mk(append(append([][2]float64(nil), exact...), [2]float64{0.5, 0.5}))); vr.Correct || vr.Reason != "incorrect" {
			t.Fatalf("click_order extra point accepted: %+v", vr)
		}
		swapped := append([][2]float64(nil), exact...)
		swapped[0], swapped[1] = swapped[1], swapped[0]
		if vr := verifyRaw(t, p, secClickRaw, mk(swapped)); vr.Correct || vr.Reason != "incorrect" {
			t.Fatalf("click_order swapped points accepted: %+v", vr)
		}
		malformed := []string{
			`{"steps":[]}`,
			`{"steps":[{}]}`,
			`{"steps":[{"angle":10}]}`,
			`{"steps":[{"points":null}]}`,
			`{"steps":[{"points":{}}]}`,
			`{"steps":[{"points":"nope"}]}`,
			`{"steps":[{"points":[[0.5,0.5]],"count":1}]}`,
			`{"steps":[{"points":[[0.5,0.5]],"choice":0}]}`,
			`{"steps":[{"points":[[0.5,0.5]],"points":[[0.5,0.5]]}]}`,
			`{"steps":[{"points":[[0.5,1.2]]}]}`,
			`{"steps":[{"points":[[0.5,-0.1]]}]}`,
			`{"steps":[{"points":[["0.5",0.5]]}]}`,
			`{"steps":[{"points":[[0.5,0.5]]},{"points":[[0.5,0.5]]}]}`,
		}
		for _, ans := range malformed {
			vr := verifyRaw(t, p, secClickRaw, []byte(ans))
			if vr.Correct || vr.Reason != "malformed" {
				t.Errorf("click_order malformed answer %s -> %+v, want malformed", ans, vr)
			}
		}
	})

	t.Run("dot_count", func(t *testing.T) {
		n := *secDot.Steps[0].Count
		mk := func(count int) []byte {
			raw, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"count": count}}})
			return raw
		}
		if vr := verifyRaw(t, p, secDotRaw, mk(n)); !vr.Correct || vr.Reason != "ok" {
			t.Fatalf("exact dot_count rejected: %+v", vr)
		}
		for _, bad := range []int{n + 1, n - 1} {
			if vr := verifyRaw(t, p, secDotRaw, mk(bad)); vr.Correct || vr.Reason != "incorrect" {
				t.Fatalf("dot_count %d accepted for answer %d: %+v", bad, n, vr)
			}
		}
		malformed := []string{
			`{"steps":[]}`,
			`{"steps":[{}]}`,
			`{"steps":[{"points":[[0.5,0.5]]}]}`,
			`{"steps":[{"angle":10}]}`,
			`{"steps":[{"choice":0}]}`,
			`{"steps":[{"count":true}]}`,
			`{"steps":[{"count":3.0}]}`,
			`{"steps":[{"count":3.5}]}`,
			`{"steps":[{"count":1e2}]}`,
			`{"steps":[{"count":-1}]}`,
			`{"steps":[{"count":"3"}]}`,
			`{"steps":[{"count":null}]}`,
			`{"steps":[{"count":[3]}]}`,
			`{"steps":[{"count":03}]}`,
			`{"steps":[{"count":3,"points":[]}]}`,
			`{"steps":[{"count":3,"choice":0}]}`,
			`{"steps":[{"count":999999999999999999999999999999}]}`,
			`{"steps":[{"count":3,"count":3}]}`,
			`{"steps":[{"count":3},{"count":3}]}`,
		}
		for _, ans := range malformed {
			vr := verifyRaw(t, p, secDotRaw, []byte(ans))
			if vr.Correct || vr.Reason != "malformed" {
				t.Errorf("dot_count malformed answer %s -> %+v, want malformed", ans, vr)
			}
		}
	})

	t.Run("block_fit", func(t *testing.T) {
		choice := *secBlock.Steps[0].Choice
		mk := func(c int) []byte {
			raw, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"choice": c}}})
			return raw
		}
		if vr := verifyRaw(t, p, secBlockRaw, mk(choice)); !vr.Correct || vr.Reason != "ok" {
			t.Fatalf("exact block_fit rejected: %+v", vr)
		}
		for _, bad := range []int{(choice + 1) % defaultBlockFitOptions, choice + defaultBlockFitOptions, 99} {
			if vr := verifyRaw(t, p, secBlockRaw, mk(bad)); vr.Correct || vr.Reason != "incorrect" {
				t.Fatalf("block_fit choice %d accepted for answer %d: %+v", bad, choice, vr)
			}
		}
		malformed := []string{
			`{"steps":[]}`,
			`{"steps":[{}]}`,
			`{"steps":[{"points":[[0.5,0.5]]}]}`,
			`{"steps":[{"angle":10}]}`,
			`{"steps":[{"count":0}]}`,
			`{"steps":[{"choice":true}]}`,
			`{"steps":[{"choice":1.0}]}`,
			`{"steps":[{"choice":1e0}]}`,
			`{"steps":[{"choice":-1}]}`,
			`{"steps":[{"choice":"1"}]}`,
			`{"steps":[{"choice":null}]}`,
			`{"steps":[{"choice":[1]}]}`,
			`{"steps":[{"choice":1,"count":1}]}`,
			`{"steps":[{"choice":1,"points":[]}]}`,
			`{"steps":[{"choice":1,"choice":1}]}`,
			`{"steps":[{"choice":1},{"choice":1}]}`,
		}
		for _, ans := range malformed {
			vr := verifyRaw(t, p, secBlockRaw, []byte(ans))
			if vr.Correct || vr.Reason != "malformed" {
				t.Errorf("block_fit malformed answer %s -> %+v, want malformed", ans, vr)
			}
		}
	})

	t.Run("secret validation", func(t *testing.T) {
		badSecrets := []string{
			`{"steps":[{"family":"click_order"}]}`,
			`{"steps":[{"family":"click_order","targets":[],"width":420,"height":300}]}`,
			`{"steps":[{"family":"click_order","targets":[[10,10]],"width":0,"height":300}]}`,
			`{"steps":[{"family":"click_order","targets":[[500,10]],"width":420,"height":300}]}`,
			`{"steps":[{"family":"click_order","targets":[[10,10],[10,10]],"width":420,"height":300}]}`,
			`{"steps":[{"family":"dot_count","width":420,"height":300}]}`,
			`{"steps":[{"family":"dot_count","count":-1,"width":420,"height":300}]}`,
			`{"steps":[{"family":"dot_count","count":3,"width":0,"height":300}]}`,
			`{"steps":[{"family":"dot_count","count":3,"width":420,"height":0}]}`,
			`{"steps":[{"family":"block_fit"}]}`,
			`{"steps":[{"family":"block_fit","choice":-1}]}`,
			`{"steps":[{"family":"block_fit","choice":4}]}`,
			`{"steps":[{"family":"block_fit","choice":4,"option_count":4}]}`,
			`{"steps":[{"family":"block_fit","choice":0,"option_count":-1}]}`,
			`{"steps":[{"family":"block_fit","choice":0,"option_count":20}]}`,
		}
		for _, secret := range badSecrets {
			_, err := p.Verify(context.Background(), providers.VerifyInput{
				Challenge: &domain.Challenge{Payload: []byte(secret)},
				Answer:    []byte(`{"steps":[{"choice":0}]}`),
			})
			if err == nil {
				t.Errorf("Verify with malformed secret %s returned nil error", secret)
			}
		}

		// Boundary secrets: choice 0 without option_count defaults to 4 options;
		// count 0 is a valid non-negative dot_count secret.
		for _, tc := range []struct {
			secret, answer string
		}{
			{`{"steps":[{"family":"block_fit","choice":0}]}`, `{"steps":[{"choice":0}]}`},
			{`{"steps":[{"family":"dot_count","count":0,"width":420,"height":300}]}`, `{"steps":[{"count":0}]}`},
			{`{"steps":[{"family":"click_order","targets":[[210,150],[105,75]],"width":420,"height":300}]}`, `{"steps":[{"points":[[0.5,0.5],[0.25,0.25]]}]}`},
		} {
			vr := verifyRaw(t, p, []byte(tc.secret), []byte(tc.answer))
			if !vr.Correct || vr.Reason != "ok" {
				t.Errorf("boundary secret %s answer %s -> %+v, want ok", tc.secret, tc.answer, vr)
			}
		}
	})
}

func TestNewFamilyHelpersBoundaries(t *testing.T) {
	targets := [][2]int{{100, 100}, {200, 100}}
	if !matchClickOrder(targets, 420, 300, [][2]float64{
		{118.0 / 420, 100.0 / 300},
		{200.0 / 420, 100.0 / 300},
	}, 18) {
		t.Fatal("click_order at exactly 18px offset should match")
	}
	if matchClickOrder(targets, 420, 300, [][2]float64{
		{118.1 / 420, 100.0 / 300},
		{200.0 / 420, 100.0 / 300},
	}, 18) {
		t.Fatal("click_order at 18.1px offset should not match")
	}
	if matchClickOrder(targets, 420, 300, [][2]float64{
		{200.0 / 420, 100.0 / 300},
		{100.0 / 420, 100.0 / 300},
	}, 18) {
		t.Fatal("click_order reversed order should not match")
	}
	if matchClickOrder(targets, 420, 300, [][2]float64{
		{100.0 / 420, 100.0 / 300},
		{200.0 / 420, 100.0 / 300},
		{150.0 / 420, 150.0 / 300},
	}, 18) {
		t.Fatal("click_order extra point should not match")
	}
	if matchClickOrder(targets, 420, 300, [][2]float64{
		{100.0 / 420, 100.0 / 300},
	}, 18) {
		t.Fatal("click_order missing point should not match")
	}
	// Vertical offset uses height for pixel conversion (300 not 420).
	if !matchClickOrder(targets, 420, 300, [][2]float64{
		{100.0 / 420, 118.0 / 300},
		{200.0 / 420, 100.0 / 300},
	}, 18) {
		t.Fatal("click_order vertical 18px offset should match")
	}

	// Deterministic occluder coverage checks.
	rect := occluder{kind: "rect", cx: 100, cy: 100, rx: 40, ry: 30}
	if !occluderCoversShape(rect, 100, 100, 10) {
		t.Fatal("rect centered on shape size 10 should cover it")
	}
	if occluderCoversShape(rect, 130, 100, 10) {
		t.Fatal("rect should not cover an offset shape crossing its edge")
	}
	if occluderContains(rect, 100, 100, 45) {
		t.Fatal("rect inset larger than half-width should be empty")
	}
	ell := occluder{kind: "ellipse", cx: 100, cy: 100, rx: 50, ry: 40}
	if !occluderCoversShape(ell, 100, 100, 10) {
		t.Fatal("ellipse centered on shape size 10 should cover it")
	}
	if occluderCoversShape(ell, 138, 100, 10) {
		t.Fatal("ellipse should not cover shape near its edge")
	}
	hex := occluder{kind: "hexagon", cx: 100, cy: 100, rx: 50, ry: 45}
	if !occluderCoversShape(hex, 100, 100, 10) {
		t.Fatal("hexagon centered on shape size 10 should cover it")
	}
	if occluderCoversShape(hex, 140, 100, 10) {
		t.Fatal("hexagon should not cover shape crossing its edge")
	}
	if !circleIntersectsOccluder(rect, 140, 100, 5) || circleIntersectsOccluder(rect, 200, 100, 5) {
		t.Fatal("circleIntersectsOccluder boundary wrong")
	}

	// Deterministic occlusion helper: a partially covered eye is not fully
	// visible, a clear eye is, and an overlapping face hides it.
	later := catSpec{
		cx: 100, cy: 100, rx: 50, ry: 40, eyeR: 5,
		eyes: [2][2]float64{{85, 94}, {115, 94}},
		ears: [2][][2]float64{
			{{60, 80}, {55, 45}, {85, 68}},
			{{140, 80}, {145, 45}, {115, 68}},
		},
	}
	if !eyeFullyVisible([2]float64{10, 10}, 5, later) {
		t.Fatal("distant eye should be fully visible")
	}
	if eyeFullyVisible([2]float64{100, 60}, 5, later) {
		t.Fatal("eye overlapping face edge should not be fully visible")
	}
	if eyeFullyVisible([2]float64{74, 53}, 5, later) {
		t.Fatal("eye overlapping ear should not be fully visible")
	}
	if eyeFullyVisible([2]float64{100, 94}, 5, later) {
		t.Fatal("eye overlapping a later face should not be fully visible")
	}

	// Sizes span [14,38] with adjacent gaps >= 4px.
	for n := 5; n <= 7; n++ {
		for i := 0; i < 15; i++ {
			sizes, err := randomOrderSizes(n)
			if err != nil {
				t.Fatalf("randomOrderSizes(%d): %v", n, err)
			}
			if len(sizes) != n || math.Abs(sizes[0]-14) > 1e-9 || math.Abs(sizes[n-1]-38) > 1e-9 {
				t.Fatalf("randomOrderSizes(%d) = %v", n, sizes)
			}
			for j := 1; j < n; j++ {
				if sizes[j]-sizes[j-1] < 4-1e-9 {
					t.Fatalf("randomOrderSizes(%d) = %v: gap < 4px", n, sizes)
				}
			}
		}
	}
}

func TestEmptyFamiliesCoverAll(t *testing.T) {
	p := New()

	// Empty Families means all eight; pickFamilies must pick uniformly with
	// crypto/rand and never repeat a family in a two-step chain.
	const samples = 800
	counts := map[string]int{}
	for i := 0; i < samples; i++ {
		picked, err := pickFamilies(nil, 1)
		if err != nil {
			t.Fatalf("pickFamilies(nil, 1): %v", err)
		}
		if len(picked) != 1 || !validFamily(picked[0]) {
			t.Fatalf("pickFamilies(nil, 1) = %v", picked)
		}
		counts[picked[0]]++
	}
	for _, fam := range allFamilies {
		if counts[fam] < 60 {
			t.Fatalf("family %s picked only %d times in %d draws: %v", fam, counts[fam], samples, counts)
		}
	}

	pairs := map[[2]string]bool{}
	for i := 0; i < 300; i++ {
		picked, err := pickFamilies(nil, 2)
		if err != nil {
			t.Fatalf("pickFamilies(nil, 2): %v", err)
		}
		if len(picked) != 2 || !validFamily(picked[0]) || !validFamily(picked[1]) || picked[0] == picked[1] {
			t.Fatalf("pickFamilies(nil, 2) = %v", picked)
		}
		pairs[[2]string{picked[0], picked[1]}] = true
	}
	if len(pairs) < 20 {
		t.Fatalf("chain=2 family pairs not varied: %d unique", len(pairs))
	}

	// Single-family chain=2 repeats that family.
	for _, fam := range allFamilies {
		picked, err := pickFamilies([]string{fam}, 2)
		if err != nil {
			t.Fatalf("pickFamilies(%s, 2): %v", fam, err)
		}
		if len(picked) != 2 || picked[0] != fam || picked[1] != fam {
			t.Fatalf("single-family chain=2 picked %v, want [%s %s]", picked, fam, fam)
		}
	}

	// End-to-end smoke: default empty config returns a valid single step, and
	// a configured chain of 2 returns two distinct families.
	_, pub, sec, _, pubRaw := createForTest(t, p, domain.CognitiveConfig{})
	checkPublicSafety(t, pubRaw)
	if len(pub.Steps) != 1 || len(sec.Steps) != 1 || !validFamily(sec.Steps[0].Family) {
		t.Fatalf("empty config chain=1 steps = %+v", sec.Steps)
	}
	_, pub, sec, _, pubRaw = createForTest(t, p, domain.CognitiveConfig{Chain: 2})
	checkPublicSafety(t, pubRaw)
	if len(pub.Steps) != 2 || len(sec.Steps) != 2 {
		t.Fatalf("empty config chain=2 steps = %d/%d", len(pub.Steps), len(sec.Steps))
	}
	a, b := sec.Steps[0].Family, sec.Steps[1].Family
	if !validFamily(a) || !validFamily(b) || a == b {
		t.Fatalf("empty config chain=2 families = %q,%q", a, b)
	}
}

func decodeRawPNG(t *testing.T, uri string) image.Image {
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
	return img
}

func countNearWhitePixels(img image.Image) int {
	n := 0
	b := img.Bounds()
	switch im := img.(type) {
	case *image.RGBA:
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				i := im.PixOffset(x, y)
				if im.Pix[i] > 225 && im.Pix[i+1] > 225 && im.Pix[i+2] > 225 {
					n++
				}
			}
		}
	case *image.NRGBA:
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				i := im.PixOffset(x, y)
				if im.Pix[i] > 225 && im.Pix[i+1] > 225 && im.Pix[i+2] > 225 {
					n++
				}
			}
		}
	default:
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				r, g, bl, _ := img.At(x, y).RGBA()
				if r > 225*257 && g > 225*257 && bl > 225*257 {
					n++
				}
			}
		}
	}
	return n
}

func TestSliderFitCreateAndVerify(t *testing.T) {
	p := New()
	for _, chain := range []int{1, 2} {
		t.Run(fmt.Sprintf("chain%d", chain), func(t *testing.T) {
			const count = 8
			if chain == 2 {
				for i := 0; i < 3; i++ {
					_, pub, sec, secRaw, pubRaw := createForTest(t, p, domain.CognitiveConfig{
						Families: []string{familySliderFit}, Chain: 2, MaxAttempts: 4,
					})
					checkPublicSafety(t, pubRaw)
					if len(pub.Steps) != 2 || len(sec.Steps) != 2 {
						t.Fatalf("chain2 steps = %d/%d", len(pub.Steps), len(sec.Steps))
					}
					for _, ps := range pub.Steps {
						if ps.Family != familySliderFit {
							t.Fatalf("chain2 family = %q", ps.Family)
						}
					}
					if vr := verifyRaw(t, p, secRaw, buildAnswer(sec)); !vr.Correct || vr.Reason != "ok" {
						t.Fatalf("chain2 correct rejected: %+v", vr)
					}
					if vr := verifyRaw(t, p, secRaw, buildAnswer(sec, "wrong", "wrong")); vr.Correct || vr.Reason != "incorrect" {
						t.Fatalf("chain2 wrong accepted: %+v", vr)
					}
				}
			}
			seenPrompts := map[string]bool{}
			seenImages := map[string]bool{}
			seenPieces := map[string]bool{}
			for i := 0; i < count; i++ {
				_, pub, sec, secRaw, pubRaw := createForTest(t, p, domain.CognitiveConfig{
					Families: []string{familySliderFit}, Chain: chain, MaxAttempts: 4,
				})
				checkPublicSafety(t, pubRaw)
				for _, leak := range []string{`"target"`, `"tolerance"`, `"angle"`, `"count"`, `"choice"`, `"points"`, `"x"`} {
					if bytes.Contains(pubRaw, []byte(leak)) {
						t.Fatalf("slider_fit public payload leaks %s", leak)
					}
				}
				if len(pub.Steps) != chain || len(sec.Steps) != chain {
					t.Fatalf("steps = %d/%d, want %d", len(pub.Steps), len(sec.Steps), chain)
				}
				for si, ps := range pub.Steps {
					ss := sec.Steps[si]
					seenPrompts[ps.Prompt] = true
					if ps.Family != familySliderFit || ps.Kind != "slider" {
						t.Fatalf("slider public step = %+v", ps)
					}
					if ps.Width != 420 || ps.Height != 300 {
						t.Fatalf("slider dimensions = %dx%d", ps.Width, ps.Height)
					}
					if ps.Piece == "" || ps.PieceWidth <= 0 || ps.PieceHeight <= 0 || ps.PieceWidth > 420 || ps.PieceHeight > 300 {
						t.Fatalf("slider piece metadata = %dx%d piece=%.20q", ps.PieceWidth, ps.PieceHeight, ps.Piece)
					}
					if ps.Reference != "" || len(ps.Options) != 0 {
						t.Fatalf("slider unexpected public fields: %+v", ps)
					}
					validPrompt := false
					for _, sp := range sliderFitPrompts {
						if ps.Prompt == sp {
							validPrompt = true
						}
					}
					if !validPrompt {
						t.Fatalf("slider prompt = %q", ps.Prompt)
					}
					imgData := decodeDataURI(t, ps.Image, 420, 300)
					seenImages[string(imgData)] = true
					pieceData := decodeDataURI(t, ps.Piece, ps.PieceWidth, ps.PieceHeight)
					seenPieces[string(pieceData)] = true

					piece := decodeRawPNG(t, ps.Piece)
					transparent, opaque := 0, 0
					for y := piece.Bounds().Min.Y; y < piece.Bounds().Max.Y; y++ {
						for x := piece.Bounds().Min.X; x < piece.Bounds().Max.X; x++ {
							_, _, _, a := piece.At(x, y).RGBA()
							switch {
							case a == 0:
								transparent++
							case a == 0xffff:
								opaque++
							}
						}
					}
					if transparent < 500 || opaque < 500 {
						t.Fatalf("slider piece alpha: transparent=%d opaque=%d", transparent, opaque)
					}

					if ss.Family != familySliderFit || ss.Target == nil || ss.Width != 420 || ss.Height != 300 || ss.Tolerance != 18 {
						t.Fatalf("slider secret = %+v", ss)
					}
					if ss.Target[1] != 150 {
						t.Fatalf("slider target y = %d, want 150", ss.Target[1])
					}
					if ss.Target[0] < int(math.Ceil(0.45*420)) || ss.Target[0] > int(math.Floor(0.85*420)) {
						t.Fatalf("slider target x = %d outside [0.45w,0.85w]", ss.Target[0])
					}
					if ss.Target[0] < ps.PieceWidth/2 || ss.Target[0] > 420-ps.PieceWidth/2 {
						t.Fatalf("slider target x = %d unreachable for piece width %d", ss.Target[0], ps.PieceWidth)
					}
					if ss.Targets != nil || ss.Count != nil || ss.Choice != nil || ss.Angle != 0 {
						t.Fatalf("slider secret has unexpected fields: %+v", ss)
					}
					// Target gap cutout at (targetX, 150) must be dark/visible,
					// and gap edges must be muted rather than a bright outline.
					img := decodeRawPNG(t, ps.Image)
					if bright := countNearWhitePixels(img); bright != 0 {
						t.Fatalf("slider background has %d near-white pixels: gap outlines must stay muted", bright)
					}
					r, g, b, _ := img.At(ss.Target[0], 150).RGBA()
					if r+g+b > 300*257 {
						t.Fatalf("target gap center too bright: %d,%d,%d", r>>8, g>>8, b>>8)
					}
				}
				// Exact answer plus tolerance boundaries mapped via width.
				mkAnswer := func(deltaX float64) []byte {
					steps := make([]map[string]any, 0, len(sec.Steps))
					for _, st := range sec.Steps {
						steps = append(steps, map[string]any{
							"x": (float64(st.Target[0]) + deltaX) / float64(st.Width),
						})
					}
					raw, _ := json.Marshal(map[string]any{"steps": steps})
					return raw
				}
				if vr := verifyRaw(t, p, secRaw, mkAnswer(0)); !vr.Correct || vr.Reason != "ok" {
					t.Fatalf("exact slider answer rejected: %+v", vr)
				}
				if vr := verifyRaw(t, p, secRaw, mkAnswer(18)); !vr.Correct || vr.Reason != "ok" {
					t.Fatalf("slider +18px rejected: %+v", vr)
				}
				if vr := verifyRaw(t, p, secRaw, mkAnswer(-18)); !vr.Correct || vr.Reason != "ok" {
					t.Fatalf("slider -18px rejected: %+v", vr)
				}
				if vr := verifyRaw(t, p, secRaw, mkAnswer(18.2)); vr.Correct || vr.Reason != "incorrect" {
					t.Fatalf("slider +18.2px accepted: %+v", vr)
				}
				if vr := verifyRaw(t, p, secRaw, mkAnswer(-18.2)); vr.Correct || vr.Reason != "incorrect" {
					t.Fatalf("slider -18.2px accepted: %+v", vr)
				}
				if vr := verifyRaw(t, p, secRaw, buildAnswer(sec)); !vr.Correct || vr.Reason != "ok" {
					t.Fatalf("slider buildAnswer rejected: %+v", vr)
				}
				if vr := verifyRaw(t, p, secRaw, buildAnswer(sec, repeatMode("wrong", chain)...)); vr.Correct || vr.Reason != "incorrect" {
					t.Fatalf("slider wrong accepted: %+v", vr)
				}
			}
			if chain == 1 && (len(seenImages) < count-1 || len(seenPieces) < count-1) {
				t.Fatalf("slider images not varied: images=%d pieces=%d of %d", len(seenImages), len(seenPieces), count)
			}
			_ = seenPrompts
		})
	}

	t.Run("malformed", func(t *testing.T) {
		_, _, _, secRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familySliderFit}})
		malformed := []string{
			`{"steps":[]}`,
			`{"steps":[{}]}`,
			`{"steps":[{"y":0.5}]}`,
			`{"steps":[{"points":[[0.5,0.5]]}]}`,
			`{"steps":[{"angle":10}]}`,
			`{"steps":[{"count":1}]}`,
			`{"steps":[{"choice":0}]}`,
			`{"steps":[{"x":true}]}`,
			`{"steps":[{"x":"0.5"}]}`,
			`{"steps":[{"x":null}]}`,
			`{"steps":[{"x":[0.5]}]}`,
			`{"steps":[{"x":{}}]}`,
			`{"steps":[{"x":-0.1}]}`,
			`{"steps":[{"x":1.1}]}`,
			`{"steps":[{"x":0.5,"y":0.5}]}`,
			`{"steps":[{"x":0.5,"x":0.5}]}`,
			`{"steps":[{"x":0.5},{"x":0.5}]}`,
			`{"steps":[{"x":NaN}]}`,
			`{"steps":[{"x":Infinity}]}`,
			`{"x":0.5}`,
			`[]`,
		}
		for _, ans := range malformed {
			vr := verifyRaw(t, p, secRaw, []byte(ans))
			if vr.Correct || vr.Reason != "malformed" {
				t.Errorf("slider malformed answer %s -> %+v, want malformed", ans, vr)
			}
		}
	})

	t.Run("secret validation", func(t *testing.T) {
		badSecrets := []string{
			`{"steps":[{"family":"slider_fit","width":420,"height":300,"tolerance":18}]}`,
			`{"steps":[{"family":"slider_fit","target":[210,150],"width":420,"height":300}]}`,
			`{"steps":[{"family":"slider_fit","target":[210,150],"width":420,"height":300,"tolerance":0}]}`,
			`{"steps":[{"family":"slider_fit","target":[210,150],"width":420,"height":300,"tolerance":-18}]}`,
			`{"steps":[{"family":"slider_fit","target":[210,150],"width":0,"height":300,"tolerance":18}]}`,
			`{"steps":[{"family":"slider_fit","target":[210,150],"width":420,"height":0,"tolerance":18}]}`,
			`{"steps":[{"family":"slider_fit","target":[420,150],"width":420,"height":300,"tolerance":18}]}`,
			`{"steps":[{"family":"slider_fit","target":[210,300],"width":420,"height":300,"tolerance":18}]}`,
			`{"steps":[{"family":"slider_fit","target":[-1,150],"width":420,"height":300,"tolerance":18}]}`,
		}
		for _, secret := range badSecrets {
			_, err := p.Verify(context.Background(), providers.VerifyInput{
				Challenge: &domain.Challenge{Payload: []byte(secret)},
				Answer:    []byte(`{"steps":[{"x":0.5}]}`),
			})
			if err == nil {
				t.Errorf("Verify with malformed slider secret %s returned nil error", secret)
			}
		}
		vr := verifyRaw(t, p,
			[]byte(`{"steps":[{"family":"slider_fit","target":[189,150],"width":420,"height":300,"tolerance":18}]}`),
			[]byte(`{"steps":[{"x":0.45}]}`))
		if !vr.Correct || vr.Reason != "ok" {
			t.Fatalf("slider boundary secret rejected: %+v", vr)
		}
		vr = verifyRaw(t, p,
			[]byte(`{"steps":[{"family":"slider_fit","target":[189,150],"width":420,"height":300,"tolerance":18}]}`),
			[]byte(`{"steps":[{"x":1}]}`))
		if vr.Correct || vr.Reason != "incorrect" {
			t.Fatalf("slider x=1 accepted for target 189: %+v", vr)
		}
	})
}

func TestSliderFitVariety(t *testing.T) {
	p := New()
	const count = 20
	prompts := map[string]bool{}
	images := map[string]bool{}
	pieces := map[string]bool{}
	targets := map[int]bool{}
	pieceWidths := map[int]bool{}
	for i := 0; i < count; i++ {
		_, pub, sec, _, pubRaw := createForTest(t, p, domain.CognitiveConfig{Families: []string{familySliderFit}})
		checkPublicSafety(t, pubRaw)
		prompts[pub.Steps[0].Prompt] = true
		images[pub.Steps[0].Image] = true
		pieces[pub.Steps[0].Piece] = true
		pieceWidths[pub.Steps[0].PieceWidth] = true
		targets[sec.Steps[0].Target[0]] = true
	}
	if len(prompts) != 2 {
		t.Fatalf("slider prompts not varied: %v", prompts)
	}
	if len(images) < count-2 {
		t.Fatalf("slider images not varied: %d of %d", len(images), count)
	}
	if len(pieces) < count-2 {
		t.Fatalf("slider pieces not varied: %d of %d", len(pieces), count)
	}
	if len(targets) < 6 {
		t.Fatalf("slider target x not varied: %v", targets)
	}
	if len(pieceWidths) < 2 {
		t.Fatalf("slider piece widths not varied: %v", pieceWidths)
	}
}

func TestSliderFitMixedChains(t *testing.T) {
	p := New()
	for _, other := range []string{familyHiddenClicks, familyDotCount, familyRotateMatch, familyBlockFit} {
		for i := 0; i < 2; i++ {
			_, pub, sec, secRaw, pubRaw := createForTest(t, p, domain.CognitiveConfig{
				Families: []string{familySliderFit, other}, Chain: 2, MaxAttempts: 4,
			})
			checkPublicSafety(t, pubRaw)
			if len(pub.Steps) != 2 || len(sec.Steps) != 2 {
				t.Fatalf("mixed chain(%s) steps = %d/%d", other, len(pub.Steps), len(sec.Steps))
			}
			seenSlider, seenOther := false, false
			for _, ps := range pub.Steps {
				if ps.Family == familySliderFit {
					seenSlider = true
				}
				if ps.Family == other {
					seenOther = true
				}
			}
			if !seenSlider || !seenOther {
				t.Fatalf("mixed chain(%s) families = %+v", other, pub.Steps)
			}
			if vr := verifyRaw(t, p, secRaw, buildAnswer(sec)); !vr.Correct || vr.Reason != "ok" {
				t.Fatalf("mixed chain(%s) correct rejected: %+v", other, vr)
			}
			if vr := verifyRaw(t, p, secRaw, buildAnswer(sec, repeatMode("wrong", 2)...)); vr.Correct || vr.Reason != "incorrect" {
				t.Fatalf("mixed chain(%s) wrong accepted: %+v", other, vr)
			}
		}
	}
}

func TestSliderGapStylesAndShapes(t *testing.T) {
	tint := rgb(0x4C, 0x3F, 0x58)
	patterns := map[int]bool{}
	edgeColors := map[string]bool{}
	nodeCount := 0
	for i := 0; i < 30; i++ {
		st, err := randomGapStyle(tint)
		if err != nil {
			t.Fatalf("randomGapStyle: %v", err)
		}
		if st.edge.R > 215 || st.edge.G > 215 || st.edge.B > 215 {
			t.Fatalf("gap edge colour %+v is too bright", st.edge)
		}
		if st.edge == st.dark {
			t.Fatalf("gap edge equals cutout fill")
		}
		if st.edgeWidth < 2 || st.edgeWidth > 3 {
			t.Fatalf("gap edge width = %d, want 2..3 hi px", st.edgeWidth)
		}
		if st.density < 45 || st.density > 79 {
			t.Fatalf("gap edge density = %d", st.density)
		}
		patterns[st.pattern] = true
		edgeColors[fmt.Sprintf("%v", st.edge)] = true
		nodeCount++
	}
	if len(patterns) < 3 {
		t.Fatalf("gap patterns not varied: %v", patterns)
	}
	if len(edgeColors) < 8 {
		t.Fatalf("gap edge colours not varied: %d unique", len(edgeColors))
	}

	if len(puzzleShapes) < 5 {
		t.Fatalf("puzzle shapes = %d, want at least 5 distinct silhouettes", len(puzzleShapes))
	}
	sigs := map[string]bool{}
	for _, kind := range puzzleShapes {
		polys := puzzleShapePolys(kind)
		if len(polys) == 0 {
			t.Fatalf("puzzle shape %d has no polygons", kind)
		}
		maxR := polysMaxRadius(polys)
		if maxR*0.95 > 56-6 {
			t.Fatalf("puzzle shape %d max radius %.1f does not fit padded piece", kind, maxR)
		}
		var sig strings.Builder
		for y := -48.0; y <= 48.0; y += 3 {
			for x := -48.0; x <= 48.0; x += 3 {
				if pointInPolys(polys, x, y) {
					sig.WriteByte('#')
				} else {
					sig.WriteByte('.')
				}
			}
		}
		key := sig.String()
		if sigs[key] {
			t.Fatalf("puzzle shape %d duplicates another silhouette", kind)
		}
		sigs[key] = true
	}
}

func TestRotateMatchScaleAndTexture(t *testing.T) {
	for _, theta := range []int{25, 45, 90, 135, 180, 225, 270, 335} {
		below, above := 0, 0
		for i := 0; i < 40; i++ {
			s, err := rotateSubjectScale(theta)
			if err != nil {
				t.Fatalf("rotateSubjectScale(%d): %v", theta, err)
			}
			if s < 0.78-1e-9 || s > 1.10+1e-9 {
				t.Fatalf("subject scale %.4f outside 0.78..1.10", s)
			}
			if math.Abs(s-1.0) < 0.039 {
				t.Fatalf("subject scale %.4f is too close to 2x reference scale", s)
			}
			rad := float64(theta) * math.Pi / 180
			extent := 86 * s * (math.Abs(math.Cos(rad)) + math.Abs(math.Sin(rad)))
			if extent > float64(rotateHeight)/2-3.99 {
				t.Fatalf("theta=%d scale=%.3f extent=%.2f clips vertically", theta, s, extent)
			}
			if s < 1.0 {
				below++
			} else {
				above++
			}
		}
		if theta == 25 && (below == 0 || above == 0) {
			t.Fatalf("theta=25 scales not varied above/below 2x: below=%d above=%d", below, above)
		}
	}

	p := New()
	for i := 0; i < 5; i++ {
		_, pub, sec, secRaw, _ := createForTest(t, p, domain.CognitiveConfig{Families: []string{familyRotateMatch}})
		ref := decodePNGImage(t, pub.Steps[0].Reference)
		subject := decodePNGImage(t, pub.Steps[0].Image)
		if ref.Bounds().Dx() == subject.Bounds().Dx() || ref.Bounds().Dy() == subject.Bounds().Dy() {
			t.Fatalf("reference and subject dimensions do not differ")
		}
		angle := float64(sec.Steps[0].Angle)
		// Simulate the masked center-crop MSE attack: rotate the subject to
		// upright, halve it to the reference size, and compare inside a
		// circular mask covering the tile.
		upright := rotateImageCW(subject, angle)
		halved := downsample(upright, rotateRefWidth, rotateRefHeight)
		var diff float64
		channels := 0
		for y := 0; y < ref.Bounds().Dy(); y++ {
			dy := float64(y) + 0.5 - float64(ref.Bounds().Dy())/2
			for x := 0; x < ref.Bounds().Dx(); x++ {
				dx := float64(x) + 0.5 - float64(ref.Bounds().Dx())/2
				if dx*dx+dy*dy > 48*48 {
					continue
				}
				ri := ref.PixOffset(ref.Bounds().Min.X+x, ref.Bounds().Min.Y+y)
				si := halved.PixOffset(halved.Bounds().Min.X+x, halved.Bounds().Min.Y+y)
				for c := 0; c < 3; c++ {
					diff += math.Abs(float64(ref.Pix[ri+c]) - float64(halved.Pix[si+c]))
					channels++
				}
			}
		}
		mean := diff / float64(channels)
		if mean < 8 {
			t.Fatalf("iteration %d: masked center-crop MSE attack too close (mean channel diff %.2f)", i, mean)
		}
		ok, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"angle": angle}}})
		if vr := verifyRaw(t, p, secRaw, ok); !vr.Correct || vr.Reason != "ok" {
			t.Fatalf("iteration %d: correct angle rejected: %+v", i, vr)
		}
		bad, _ := json.Marshal(map[string]any{"steps": []map[string]any{{"angle": angle + 8}}})
		if vr := verifyRaw(t, p, secRaw, bad); vr.Correct || vr.Reason != "incorrect" {
			t.Fatalf("iteration %d: wrong angle accepted: %+v", i, vr)
		}
	}
}
