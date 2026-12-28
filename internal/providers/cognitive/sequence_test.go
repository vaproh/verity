package cognitive

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/gif"
	"strings"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

const gifPrefix = "data:image/gif;base64,"

func decodeSequenceGIF(t *testing.T, uri string) ([]byte, *gif.GIF) {
	t.Helper()
	if !strings.HasPrefix(uri, gifPrefix) {
		t.Fatalf("image URI missing data GIF prefix: %.40q", uri)
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, gifPrefix))
	if err != nil {
		t.Fatalf("decode gif base64: %v", err)
	}
	if len(data) < 6 || string(data[:3]) != "GIF" {
		t.Fatalf("image is not a GIF")
	}
	g, err := gif.DecodeAll(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("gif.DecodeAll: %v", err)
	}
	return data, g
}

// gifExtensionLabels walks top-level GIF blocks and returns comment (0xFE)
// and application (0xFF) extension labels, so compressed pixel data is never
// mistaken for an extension.
func gifExtensionLabels(t *testing.T, data []byte) []byte {
	t.Helper()
	if len(data) < 13 || string(data[:3]) != "GIF" {
		t.Fatalf("invalid GIF header")
	}
	packed := data[10]
	pos := 13
	if packed&0x80 != 0 {
		pos += 3 * (1 << ((packed & 0x07) + 1))
	}
	skipSubBlocks := func() {
		for pos < len(data) {
			n := int(data[pos])
			pos++
			if n == 0 {
				return
			}
			pos += n
			if pos > len(data) {
				t.Fatalf("truncated GIF sub-block")
			}
		}
		t.Fatalf("unterminated GIF sub-block")
	}
	var labels []byte
	for pos < len(data) {
		b := data[pos]
		pos++
		switch b {
		case 0x3B:
			return labels
		case 0x21:
			if pos >= len(data) {
				t.Fatalf("truncated GIF extension")
			}
			label := data[pos]
			pos++
			if label == 0xFE || label == 0xFF {
				labels = append(labels, label)
			}
			skipSubBlocks()
		case 0x2C:
			if pos+9 > len(data) {
				t.Fatalf("truncated GIF image descriptor")
			}
			packed := data[pos+8]
			pos += 9
			if packed&0x80 != 0 {
				pos += 3 * (1 << ((packed & 0x07) + 1))
			}
			if pos >= len(data) {
				t.Fatalf("truncated GIF LZW block")
			}
			pos++ // LZW minimum code size
			skipSubBlocks()
		default:
			t.Fatalf("unexpected GIF block 0x%02x at %d", b, pos-1)
		}
	}
	t.Fatalf("GIF missing trailer")
	return nil
}

func sequenceAnswerRaw(t *testing.T, seq []int) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"steps": []map[string]any{{"sequence": seq}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func compositeSequenceFrames(g *gif.GIF) []*image.RGBA {
	w, h := g.Config.Width, g.Config.Height
	cur := image.NewRGBA(image.Rect(0, 0, w, h))
	out := make([]*image.RGBA, len(g.Image))
	for i, fr := range g.Image {
		b := fr.Bounds()
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				c := fr.Palette[fr.ColorIndexAt(x, y)]
				r, gg, bb, a := c.RGBA()
				if a == 0 {
					continue
				}
				o := cur.PixOffset(x, y)
				cur.Pix[o] = uint8(r >> 8)
				cur.Pix[o+1] = uint8(gg >> 8)
				cur.Pix[o+2] = uint8(bb >> 8)
				cur.Pix[o+3] = 255
			}
		}
		snap := image.NewRGBA(cur.Rect)
		copy(snap.Pix, cur.Pix)
		out[i] = snap
	}
	return out
}

func sequenceFrameMeanLuma(img *image.RGBA) int {
	total := int64(0)
	n := int64(0)
	for i := 0; i+3 < len(img.Pix); i += 4 {
		total += int64(int(img.Pix[i])*299 + int(img.Pix[i+1])*587 + int(img.Pix[i+2])*114)
		n++
	}
	if n == 0 {
		return 0
	}
	return int(total / (n * 1000))
}

func checkSequenceStep(t *testing.T, ps publicStep, ss secretStep, maxGIFBytes int) int {
	t.Helper()
	if ps.Family != familySequenceRecall || ss.Family != familySequenceRecall {
		t.Fatalf("step families = %q/%q", ps.Family, ss.Family)
	}
	if ps.Kind != "sequence" || ps.Width != 420 || ps.Height != 300 {
		t.Fatalf("sequence public step = %+v", ps)
	}
	if ps.GridRows != 3 || ps.GridCols != 3 {
		t.Fatalf("public grid = %dx%d, want 3x3", ps.GridRows, ps.GridCols)
	}
	if ps.Reference != "" || ps.Piece != "" || len(ps.Options) != 0 {
		t.Fatalf("sequence has unexpected public fields: %+v", ps)
	}
	wantPrompt := fmt.Sprintf("Watch %d tiles light up in order, then click them in the same order.", ps.SequenceLength)
	if ps.Prompt != wantPrompt {
		t.Fatalf("sequence prompt = %q, want %q", ps.Prompt, wantPrompt)
	}
	if ss.GridRows != 3 || ss.GridCols != 3 {
		t.Fatalf("secret grid = %dx%d, want 3x3", ss.GridRows, ss.GridCols)
	}
	if len(ss.Sequence) != ps.SequenceLength || len(ss.Sequence) < 2 || len(ss.Sequence) > 9 {
		t.Fatalf("sequence secret = %v, public length = %d", ss.Sequence, ps.SequenceLength)
	}
	seen := map[int]bool{}
	for _, idx := range ss.Sequence {
		if idx < 0 || idx >= 9 || seen[idx] {
			t.Fatalf("invalid sequence secret %v", ss.Sequence)
		}
		seen[idx] = true
	}
	if ss.Targets != nil || ss.Target != nil || ss.Count != nil || ss.Choice != nil ||
		ss.OptionCount != 0 || ss.Width != 0 || ss.Height != 0 || ss.Angle != 0 || ss.Tolerance != 0 {
		t.Fatalf("sequence secret has unexpected fields: %+v", ss)
	}
	if err := validateSecret(secretPayload{Steps: []secretStep{ss}}); err != nil {
		t.Fatalf("generated sequence secret rejected: %v", err)
	}

	data, g := decodeSequenceGIF(t, ps.Image)
	if maxGIFBytes > 0 && len(data) > maxGIFBytes {
		t.Errorf("sequence GIF too large: %d bytes (budget %d)", len(data), maxGIFBytes)
	}
	if g.LoopCount >= 0 {
		t.Fatalf("GIF LoopCount = %d, want < 0 (one-shot)", g.LoopCount)
	}
	if g.Config.Width != 420 || g.Config.Height != 300 {
		t.Fatalf("GIF config dimensions = %dx%d", g.Config.Width, g.Config.Height)
	}
	if len(g.Image) == 0 || len(g.Image) != len(g.Delay) {
		t.Fatalf("GIF frames/delays = %d/%d", len(g.Image), len(g.Delay))
	}
	if labels := gifExtensionLabels(t, data); len(labels) != 0 {
		t.Fatalf("GIF has unexpected extension labels: %v", labels)
	}
	n := len(ss.Sequence)
	wantFrames := 2*n + 1
	if len(g.Image) != wantFrames {
		t.Fatalf("GIF frames = %d, want %d for sequence length %d", len(g.Image), wantFrames, n)
	}
	totalCs := 0
	for i, delay := range g.Delay {
		totalCs += delay
		b := g.Image[i].Bounds()
		if b.Dx() != 420 || b.Dy() != 300 {
			t.Fatalf("frame %d dimensions = %dx%d", i, b.Dx(), b.Dy())
		}
		switch {
		case i == 0:
			if delay < 60 || delay > 80 {
				t.Fatalf("initial idle delay = %d, want 60..80cs", delay)
			}
		case i == len(g.Image)-1:
			if delay < 40 || delay > 55 {
				t.Fatalf("final idle delay = %d, want 40..55cs", delay)
			}
		case i%2 == 1:
			if delay < 50 || delay > 65 {
				t.Fatalf("highlight frame %d delay = %d, want 50..65cs", i, delay)
			}
		default:
			if delay < 15 || delay > 25 {
				t.Fatalf("gap frame %d delay = %d, want 15..25cs", i, delay)
			}
		}
	}
	if totalCs*10 != ps.DurationMS {
		t.Fatalf("duration_ms = %d, GIF delays sum = %dms", ps.DurationMS, totalCs*10)
	}
	logical := compositeSequenceFrames(g)
	idle := logical[0]
	idleLuma := sequenceFrameMeanLuma(idle)
	highlights := map[string]bool{}
	for k := 0; k < n; k++ {
		hi := logical[2*k+1]
		key := string(hi.Pix)
		if bytes.Equal(hi.Pix, idle.Pix) {
			t.Fatalf("highlight frame %d identical to idle frame", 2*k+1)
		}
		if highlights[key] {
			t.Fatalf("highlight frame %d duplicate of earlier highlight", 2*k+1)
		}
		highlights[key] = true
		if luma := sequenceFrameMeanLuma(hi); luma <= idleLuma {
			t.Fatalf("highlight frame %d luma %d not brighter than idle %d", 2*k+1, luma, idleLuma)
		}
		if k < n-1 {
			gap := logical[2*k+2]
			if !bytes.Equal(gap.Pix, idle.Pix) {
				t.Fatalf("gap frame %d differs from idle", 2*k+2)
			}
		}
	}
	if !bytes.Equal(logical[len(logical)-1].Pix, idle.Pix) {
		t.Fatalf("final frame differs from idle")
	}
	return len(data)
}

func TestSequenceRecallCreateAndVerify(t *testing.T) {
	p := New()
	sizes := map[int]int{}
	durations := map[int]bool{}
	for _, chain := range []int{1, 2} {
		t.Run(fmt.Sprintf("chain%d", chain), func(t *testing.T) {
			const count = 4
			seenImages := map[string]bool{}
			for i := 0; i < count; i++ {
				_, pub, sec, secRaw, pubRaw := createForTest(t, p, domain.CognitiveConfig{
					Families:    []string{familySequenceRecall},
					Chain:       chain,
					MaxAttempts: 4,
				})
				checkPublicSafety(t, pubRaw)
				if bytes.Contains(pubRaw, []byte(`"sequence":`)) {
					t.Fatalf("sequence_recall public payload leaks sequence key")
				}
				if len(pub.Steps) != chain || len(sec.Steps) != chain {
					t.Fatalf("steps = %d/%d, want %d", len(pub.Steps), len(sec.Steps), chain)
				}
				for si, ps := range pub.Steps {
					ss := sec.Steps[si]
					n := len(ss.Sequence)
					wantMin, wantMax := 3, 4
					if si == 1 && chain == 2 {
						wantMin, wantMax = 4, 5
					}
					if n < wantMin || n > wantMax {
						t.Fatalf("chain%d step%d sequence length = %d, want %d..%d", chain, si, n, wantMin, wantMax)
					}
					sz := checkSequenceStep(t, ps, ss, 96*1024)
					sizes[sz] = sz
					durations[ps.DurationMS] = true
					seenImages[ps.Image] = true
				}
				if vr := verifyRaw(t, p, secRaw, buildAnswer(sec)); !vr.Correct || vr.Reason != "ok" {
					t.Fatalf("correct answer rejected: %+v", vr)
				}
				if wr := verifyRaw(t, p, secRaw, buildAnswer(sec, repeatMode("wrong", chain)...)); wr.Correct || wr.Reason != "incorrect" {
					t.Fatalf("wrong answer accepted: %+v", wr)
				}
			}
			if len(seenImages) < count*chain-1 {
				t.Fatalf("sequence GIFs not varied: %d unique of %d", len(seenImages), count*chain)
			}
		})
	}
	maxSize, minSize := 0, 1<<30
	for sz := range sizes {
		if sz > maxSize {
			maxSize = sz
		}
		if sz < minSize {
			minSize = sz
		}
	}
	t.Logf("sequence_recall GIF sizes: min=%d bytes max=%d bytes; durations=%d", minSize, maxSize, len(durations))
}

func TestSequenceRecallStrictAnswersAndSecrets(t *testing.T) {
	p := New()
	_, _, sec, secRaw, pubRaw := createForTest(t, p, domain.CognitiveConfig{
		Families: []string{familySequenceRecall},
	})
	checkPublicSafety(t, pubRaw)
	ss := sec.Steps[0]
	seq := ss.Sequence
	if len(seq) < 3 {
		t.Fatalf("unexpected short generated sequence %v", seq)
	}

	t.Run("answers", func(t *testing.T) {
		if vr := verifyRaw(t, p, secRaw, sequenceAnswerRaw(t, seq)); !vr.Correct || vr.Reason != "ok" {
			t.Fatalf("exact sequence rejected: %+v", vr)
		}

		reversed := append([]int(nil), seq...)
		for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
			reversed[i], reversed[j] = reversed[j], reversed[i]
		}
		swapped := append([]int(nil), seq...)
		swapped[0], swapped[1] = swapped[1], swapped[0]

		dupAnswer := append([]int(nil), seq...)
		dupAnswer[1] = dupAnswer[0]
		outOfRange := append([]int(nil), seq...)
		outOfRange[len(outOfRange)-1] = 9
		extra := append(append([]int(nil), seq...), 0)
		missing := append([]int(nil), seq[:len(seq)-1]...)

		incorrect := map[string][]int{
			"reversed":     reversed,
			"swapped":      swapped,
			"duplicate":    dupAnswer,
			"out_of_range": outOfRange,
			"extra":        extra,
			"missing":      missing,
			"empty":        {},
		}
		for name, ans := range incorrect {
			if vr := verifyRaw(t, p, secRaw, sequenceAnswerRaw(t, ans)); vr.Correct || vr.Reason != "incorrect" {
				t.Errorf("%s sequence %v -> %+v, want incorrect", name, ans, vr)
			}
		}

		malformed := []string{
			`{"steps":[]}`,
			`{"steps":[{}]}`,
			`{"steps":[{"points":[[0.5,0.5]]}]}`,
			`{"steps":[{"angle":10}]}`,
			`{"steps":[{"count":1}]}`,
			`{"steps":[{"choice":0}]}`,
			`{"steps":[{"x":0.5}]}`,
			`{"steps":[{"sequence":null}]}`,
			`{"steps":[{"sequence":{}}]}`,
			`{"steps":[{"sequence":1}]}`,
			`{"steps":[{"sequence":"0,1,2"}]}`,
			`{"steps":[{"sequence":true}]}`,
			`{"steps":[{"sequence":[true,1]}]}`,
			`{"steps":[{"sequence":[1.0,2]}]}`,
			`{"steps":[{"sequence":[1.5,2]}]}`,
			`{"steps":[{"sequence":[1e0,2]}]}`,
			`{"steps":[{"sequence":[-1,2]}]}`,
			`{"steps":[{"sequence":["1",2]}]}`,
			`{"steps":[{"sequence":[[1],2]}]}`,
			`{"steps":[{"sequence":[null,2]}]}`,
			`{"steps":[{"sequence":[01,2]}]}`,
			`{"steps":[{"sequence":[0,1]},{}]}`,
			`{"steps":[{"sequence":[0,1]},{"sequence":[0,1]}]}`,
			`{"steps":[{"sequence":[0,1],"x":1}]}`,
			`{"steps":[{"sequence":[0,1],"sequence":[0,1]}]}`,
			`{"step":[{"sequence":[0,1]}]}`,
			`[]`,
		}
		for _, ans := range malformed {
			vr := verifyRaw(t, p, secRaw, []byte(ans))
			if vr.Correct || vr.Reason != "malformed" {
				t.Errorf("sequence malformed answer %s -> %+v, want malformed", ans, vr)
			}
		}
	})

	t.Run("secret validation", func(t *testing.T) {
		badSecrets := []string{
			`{"steps":[{"family":"sequence_recall"}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0,1]}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0,1],"grid_rows":3,"grid_cols":0}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0,1],"grid_rows":0,"grid_cols":3}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0],"grid_rows":3,"grid_cols":3}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0,1,2,3,4,5,6,7,8,0],"grid_rows":3,"grid_cols":3}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0,1,0],"grid_rows":3,"grid_cols":3}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0,1,9],"grid_rows":3,"grid_cols":3}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0,1,-1],"grid_rows":3,"grid_cols":3}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0,1,4],"grid_rows":2,"grid_cols":2}]}`,
			`{"steps":[{"family":"sequence_recall","sequence":[0,1],"grid_rows":-3,"grid_cols":3}]}`,
		}
		for _, secret := range badSecrets {
			_, err := p.Verify(context.Background(), providers.VerifyInput{
				Challenge: &domain.Challenge{Payload: []byte(secret)},
				Answer:    []byte(`{"steps":[{"sequence":[0,1]}]}`),
			})
			if err == nil {
				t.Errorf("Verify with malformed sequence secret %s returned nil error", secret)
			}
		}
		for _, tc := range []struct {
			secret, answer string
		}{
			{
				`{"steps":[{"family":"sequence_recall","sequence":[0,1],"grid_rows":3,"grid_cols":3}]}`,
				`{"steps":[{"sequence":[0,1]}]}`,
			},
			{
				`{"steps":[{"family":"sequence_recall","sequence":[8,0,4,2,6,1,3,5,7],"grid_rows":3,"grid_cols":3}]}`,
				`{"steps":[{"sequence":[8,0,4,2,6,1,3,5,7]}]}`,
			},
			{
				`{"steps":[{"family":"sequence_recall","sequence":[1,0],"grid_rows":1,"grid_cols":2}]}`,
				`{"steps":[{"sequence":[1,0]}]}`,
			},
		} {
			vr := verifyRaw(t, p, []byte(tc.secret), []byte(tc.answer))
			if !vr.Correct || vr.Reason != "ok" {
				t.Errorf("boundary sequence secret %s answer %s -> %+v, want ok", tc.secret, tc.answer, vr)
			}
		}
	})

	t.Run("mixed_chain", func(t *testing.T) {
		for _, other := range []string{familySliderFit, familyClickOrder, familyDotCount} {
			_, pub, secChain, secChainRaw, pubChainRaw := createForTest(t, p, domain.CognitiveConfig{
				Families: []string{familySequenceRecall, other},
				Chain:    2,
			})
			checkPublicSafety(t, pubChainRaw)
			if len(pub.Steps) != 2 || len(secChain.Steps) != 2 {
				t.Fatalf("mixed chain(%s) steps = %d/%d", other, len(pub.Steps), len(secChain.Steps))
			}
			seenSeq, seenOther := false, false
			for i, ps := range pub.Steps {
				if ps.Family == familySequenceRecall {
					seenSeq = true
					checkSequenceStep(t, ps, secChain.Steps[i], 0)
				}
				if ps.Family == other {
					seenOther = true
				}
			}
			if !seenSeq || !seenOther {
				t.Fatalf("mixed chain(%s) families = %+v", other, pub.Steps)
			}
			if vr := verifyRaw(t, p, secChainRaw, buildAnswer(secChain)); !vr.Correct || vr.Reason != "ok" {
				t.Fatalf("mixed chain(%s) correct rejected: %+v", other, vr)
			}
			if vr := verifyRaw(t, p, secChainRaw, buildAnswer(secChain, repeatMode("wrong", 2)...)); vr.Correct || vr.Reason != "incorrect" {
				t.Fatalf("mixed chain(%s) wrong accepted: %+v", other, vr)
			}
		}
	})
}

func TestSequenceRecallChain2Strict(t *testing.T) {
	p := New()
	for i := 0; i < 4; i++ {
		_, pub, sec, secRaw, pubRaw := createForTest(t, p, domain.CognitiveConfig{
			Families: []string{familySequenceRecall},
			Chain:    2,
		})
		checkPublicSafety(t, pubRaw)
		if len(pub.Steps) != 2 || len(sec.Steps) != 2 {
			t.Fatalf("chain2 steps = %d/%d", len(pub.Steps), len(sec.Steps))
		}
		if len(sec.Steps[0].Sequence) < 3 || len(sec.Steps[0].Sequence) > 4 {
			t.Fatalf("chain2 step0 length = %d, want 3..4", len(sec.Steps[0].Sequence))
		}
		if len(sec.Steps[1].Sequence) < 4 || len(sec.Steps[1].Sequence) > 5 {
			t.Fatalf("chain2 step1 length = %d, want 4..5", len(sec.Steps[1].Sequence))
		}
		checkSequenceStep(t, pub.Steps[0], sec.Steps[0], 96*1024)
		checkSequenceStep(t, pub.Steps[1], sec.Steps[1], 96*1024)

		// Wrong answer on either step fails the chain; malformed anywhere fails.
		for si := 0; si < 2; si++ {
			steps := make([]map[string]any, 0, 2)
			for j, st := range sec.Steps {
				seq := append([]int(nil), st.Sequence...)
				if j == si {
					seq[0], seq[1] = seq[1], seq[0]
				}
				steps = append(steps, map[string]any{"sequence": seq})
			}
			raw, _ := json.Marshal(map[string]any{"steps": steps})
			if vr := verifyRaw(t, p, secRaw, raw); vr.Correct || vr.Reason != "incorrect" {
				t.Fatalf("chain2 wrong step%d accepted: %+v", si, vr)
			}
		}
		malformed := `{"steps":[{"sequence":[0,1,0]},{"sequence":null}]}`
		if vr := verifyRaw(t, p, secRaw, []byte(malformed)); vr.Correct || vr.Reason != "malformed" {
			t.Fatalf("chain2 malformed accepted: %+v", vr)
		}
		// Both correct, via explicit single-key objects.
		steps := make([]map[string]any, 0, 2)
		for _, st := range sec.Steps {
			steps = append(steps, map[string]any{"sequence": st.Sequence})
		}
		raw, _ := json.Marshal(map[string]any{"steps": steps})
		if vr := verifyRaw(t, p, secRaw, raw); !vr.Correct || vr.Reason != "ok" {
			t.Fatalf("chain2 correct rejected: %+v", vr)
		}
	}
}

func TestSequenceRecallVariety(t *testing.T) {
	p := New()
	const count = 12
	images := map[string]bool{}
	sequences := map[string]bool{}
	lengths := map[int]bool{}
	accentLumas := map[int]bool{}
	for i := 0; i < count; i++ {
		_, pub, sec, _, pubRaw := createForTest(t, p, domain.CognitiveConfig{
			Families: []string{familySequenceRecall},
		})
		checkPublicSafety(t, pubRaw)
		ps := pub.Steps[0]
		ss := sec.Steps[0]
		images[ps.Image] = true
		lengths[len(ss.Sequence)] = true
		key, _ := json.Marshal(ss.Sequence)
		sequences[string(key)] = true
		_, g := decodeSequenceGIF(t, ps.Image)
		accentLumas[sequenceFrameMeanLuma(compositeSequenceFrames(g)[1])] = true
	}
	if len(lengths) < 2 {
		t.Fatalf("sequence lengths not varied: %v", lengths)
	}
	if len(images) < count-1 {
		t.Fatalf("sequence GIFs not varied: %d of %d", len(images), count)
	}
	if len(sequences) < count-1 {
		t.Fatalf("sequences not varied: %d of %d", len(sequences), count)
	}
	if len(accentLumas) < 2 {
		t.Fatalf("highlight accents not varied: %v", accentLumas)
	}
}
