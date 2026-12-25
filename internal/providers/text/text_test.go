package text

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"strings"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

func input(length int, fontName, background, strength string, maxAttempts int) providers.CreateInput {
	return providers.CreateInput{
		ChallengeID: "chl_text",
		SiteID:      "site_1",
		SessionID:   "ses_1",
		Strength:    strength,
		Config: domain.ChallengeConfig{
			Text: domain.TextConfig{
				Length:      length,
				Font:        fontName,
				Background:  background,
				MaxAttempts: maxAttempts,
			},
		},
	}
}

func create(t *testing.T, in providers.CreateInput) (*providers.CreateResult, publicPayload, []byte, []byte) {
	t.Helper()
	res, err := New().Create(context.Background(), in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	pubJSON, err := json.Marshal(res.Public)
	if err != nil {
		t.Fatal(err)
	}
	var pub publicPayload
	if err := json.Unmarshal(pubJSON, &pub); err != nil {
		t.Fatal(err)
	}
	secJSON, err := json.Marshal(res.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return res, pub, pubJSON, secJSON
}

func TestAllFontsAndBackgroundsDecode(t *testing.T) {
	p := New()
	if p.Type() != "text" {
		t.Fatalf("type=%q", p.Type())
	}
	for _, fontName := range []string{"sans", "mono", "bold", "mono-bold"} {
		for _, bg := range []string{"light", "dark", "random"} {
			res, pub, pubJSON, _ := create(t, input(5, fontName, bg, providers.StrengthInteractive, 3))
			if pub.Prompt != "Enter the characters shown" {
				t.Errorf("%s/%s prompt=%q", fontName, bg, pub.Prompt)
			}
			wantW := 36*5 + 56
			if pub.Width != wantW || pub.Height != 84 {
				t.Errorf("%s/%s size=%dx%d want %dx84", fontName, bg, pub.Width, pub.Height, wantW)
			}
			if !strings.HasPrefix(pub.Image, "data:image/png;base64,") {
				t.Fatalf("%s/%s bad image prefix", fontName, bg)
			}
			raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(pub.Image, "data:image/png;base64,"))
			if err != nil {
				t.Fatalf("%s/%s base64: %v", fontName, bg, err)
			}
			img, err := png.Decode(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("%s/%s png: %v", fontName, bg, err)
			}
			if img.Bounds().Dx() != pub.Width || img.Bounds().Dy() != pub.Height {
				t.Errorf("%s/%s decoded bounds=%v", fontName, bg, img.Bounds())
			}
			// Background corners are opaque.
			_, _, _, a := img.At(0, 0).RGBA()
			if a != 0xffff {
				t.Errorf("%s/%s background not opaque: alpha=%d", fontName, bg, a)
			}
			// Image has more than one color (glyphs and noise were drawn).
			colors := map[uint32]bool{}
			for y := 0; y < img.Bounds().Dy(); y++ {
				for x := 0; x < img.Bounds().Dx(); x++ {
					r, g, b, _ := img.At(x, y).RGBA()
					colors[(r>>8)<<16|(g>>8)<<8|(b>>8)] = true
				}
			}
			if len(colors) < 30 {
				t.Errorf("%s/%s too few colors (%d), image likely blank", fontName, bg, len(colors))
			}
			code := res.Secret.(secretPayload).Code
			if len(code) != 5 {
				t.Errorf("code length=%d", len(code))
			}
			for _, c := range code {
				if !strings.ContainsRune(alphabet, c) {
					t.Errorf("code %q has char outside alphabet: %q", code, c)
				}
			}
			if strings.Contains(string(pubJSON), code) {
				t.Errorf("%s/%s public payload contains secret code %q: %s", fontName, bg, code, pubJSON)
			}
			if strings.Contains(string(pubJSON), `"code"`) {
				t.Errorf("%s/%s public payload contains code field: %s", fontName, bg, pubJSON)
			}
			if res.MaxAttempts != 3 {
				t.Errorf("MaxAttempts=%d", res.MaxAttempts)
			}
		}
	}
}

func TestLengthRulesAndAttempts(t *testing.T) {
	cases := []struct {
		length   int
		strength string
		want     int
	}{
		{4, providers.StrengthInteractive, 4},
		{5, providers.StrengthInteractive, 5},
		{8, providers.StrengthInteractive, 8},
		{4, providers.StrengthStrong, 5},
		{5, providers.StrengthStrong, 6},
		{8, providers.StrengthStrong, 8},
		{2, providers.StrengthInteractive, 4},
		{20, providers.StrengthInteractive, 8},
	}
	for _, tc := range cases {
		res, pub, _, _ := create(t, input(tc.length, "sans", "light", tc.strength, 4))
		code := res.Secret.(secretPayload).Code
		if len(code) != tc.want {
			t.Errorf("length=%d strength=%s -> code len %d want %d", tc.length, tc.strength, len(code), tc.want)
		}
		if pub.Width != 36*tc.want+56 {
			t.Errorf("width=%d want %d", pub.Width, 36*tc.want+56)
		}
		if res.MaxAttempts != 4 {
			t.Errorf("MaxAttempts=%d want 4", res.MaxAttempts)
		}
	}
}

func TestVerify(t *testing.T) {
	p := New()
	res, _, _, secJSON := create(t, input(5, "sans", "light", providers.StrengthInteractive, 3))
	code := res.Secret.(secretPayload).Code
	ch := &domain.Challenge{Payload: secJSON}
	check := func(raw string) providers.VerifyResult {
		t.Helper()
		vr, err := p.Verify(context.Background(), providers.VerifyInput{Challenge: ch, Answer: json.RawMessage(raw)})
		if err != nil {
			t.Fatalf("verify %s: %v", raw, err)
		}
		return vr
	}
	for _, raw := range []string{
		mustJSON(t, code),
		mustJSON(t, strings.ToLower(code)),
		mustJSON(t, "  "+code+" \n"),
		mustJSON(t, " "+strings.ToLower(code)+" "),
	} {
		if vr := check(raw); !vr.Correct || vr.Reason != "ok" {
			t.Errorf("answer %s: got %+v", raw, vr)
		}
	}
	wrong := flipCaseFirst(code)
	if vr := check(mustJSON(t, wrong)); vr.Correct || vr.Reason != "incorrect" {
		t.Errorf("wrong code: %+v", vr)
	}
	for _, bad := range []string{``, `""`, `"   "`, `123`, `true`, `null`, `[]`, `{}`, `["` + code + `"]`} {
		vr := check(bad)
		if vr.Correct {
			t.Errorf("malformed %q accepted: %+v", bad, vr)
		}
		if vr.Reason != "malformed" && vr.Reason != "incorrect" {
			t.Errorf("malformed %q unexpected reason %q", bad, vr.Reason)
		}
	}
	long := strings.Repeat("A", 17)
	if vr := check(mustJSON(t, long)); vr.Correct || vr.Reason != "malformed" {
		t.Errorf("too-long answer: %+v", vr)
	}
	if vr := check(mustJSON(t, code+"A")); vr.Correct || vr.Reason != "incorrect" {
		t.Errorf("extra char answer: %+v", vr)
	}
}

func mustJSON(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func flipCaseFirst(s string) string {
	return s + "Z"
}
