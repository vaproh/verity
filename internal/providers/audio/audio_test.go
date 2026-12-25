package audio

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"
	"sync"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

func input(lang string, length int, strength string, maxAttempts int) providers.CreateInput {
	return providers.CreateInput{
		ChallengeID: "chl_audio",
		SiteID:      "site_1",
		SessionID:   "ses_1",
		Strength:    strength,
		Config: domain.ChallengeConfig{
			Audio: domain.AudioConfig{
				Language:    lang,
				Length:      length,
				MaxAttempts: maxAttempts,
			},
		},
	}
}

func create(t *testing.T, p *Provider, in providers.CreateInput) (*providers.CreateResult, publicPayload, []byte, []byte) {
	t.Helper()
	res, err := p.Create(context.Background(), in)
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

func TestAllLanguagesCreateValidWAV(t *testing.T) {
	p := New()
	if p.Type() != "audio" {
		t.Fatalf("type=%q", p.Type())
	}
	for _, lang := range domain.AudioLanguages {
		res, pub, pubJSON, _ := create(t, p, input(lang, 5, providers.StrengthInteractive, 3))
		if pub.Language != lang {
			t.Errorf("%s language=%q", lang, pub.Language)
		}
		if pub.Length != 5 {
			t.Errorf("%s length=%d", lang, pub.Length)
		}
		if pub.Prompt != "Listen and type the digits you hear" {
			t.Errorf("%s prompt=%q", lang, pub.Prompt)
		}
		if res.MaxAttempts != 3 {
			t.Errorf("%s MaxAttempts=%d", lang, res.MaxAttempts)
		}
		if !strings.HasPrefix(pub.Audio, "data:audio/wav;base64,") {
			t.Fatalf("%s bad audio prefix", lang)
		}
		wav, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(pub.Audio, "data:audio/wav;base64,"))
		if err != nil {
			t.Fatalf("%s base64: %v", lang, err)
		}
		if len(wav) < 44 || string(wav[0:4]) != "RIFF" || string(wav[8:12]) != "WAVE" {
			t.Fatalf("%s bad RIFF/WAVE header", lang)
		}
		if got := binary.LittleEndian.Uint32(wav[4:8]); int(got) != len(wav)-8 {
			t.Errorf("%s RIFF size=%d want %d", lang, got, len(wav)-8)
		}
		// Check fmt chunk explicitly: PCM, mono, 16000 Hz, 16-bit.
		if string(wav[12:16]) != "fmt " || binary.LittleEndian.Uint32(wav[16:20]) != 16 {
			t.Fatalf("%s bad fmt chunk", lang)
		}
		if binary.LittleEndian.Uint16(wav[20:22]) != 1 || binary.LittleEndian.Uint16(wav[22:24]) != 1 {
			t.Errorf("%s not PCM mono", lang)
		}
		if binary.LittleEndian.Uint32(wav[24:28]) != 16000 || binary.LittleEndian.Uint16(wav[34:36]) != 16 {
			t.Errorf("%s not 16-bit 16kHz", lang)
		}
		pcm, err := decodeWAV(wav)
		if err != nil {
			t.Fatalf("%s decodeWAV: %v", lang, err)
		}
		if len(pcm) == 0 {
			t.Fatalf("%s empty PCM", lang)
		}
		dur := float64(len(pcm)) / 16000
		if dur < 0.8 || dur > 6.0 {
			t.Errorf("%s duration=%.2fs out of reasonable range", lang, dur)
		}
		peak := 0
		var energy float64
		for _, s := range pcm {
			a := int(s)
			if a < 0 {
				a = -a
			}
			if a > peak {
				peak = a
			}
			energy += float64(s) * float64(s)
		}
		if peak < 28000 || peak > 32767 {
			t.Errorf("%s peak=%d, want near 0.9 full scale", lang, peak)
		}
		if math.Sqrt(energy/float64(len(pcm))) < 500 {
			t.Errorf("%s audio appears near-silent (rms too low)", lang)
		}

		code := res.Secret.(secretPayload).Code
		if len(code) != 5 {
			t.Errorf("%s code length=%d", lang, len(code))
		}
		for _, c := range code {
			if c < '0' || c > '9' {
				t.Errorf("%s code has non-digit %q", lang, c)
			}
		}
		if strings.Contains(string(pubJSON), `"code"`) {
			t.Errorf("%s public payload contains code key: %s", lang, pubJSON)
		}
		if strings.Contains(pub.Prompt, code) || bytes.Contains(wav, []byte(code)) {
			t.Errorf("%s public payload leaks code %q", lang, code)
		}
		var m map[string]any
		if err := json.Unmarshal(pubJSON, &m); err != nil {
			t.Fatal(err)
		}
		for k := range m {
			switch k {
			case "audio", "language", "length", "prompt":
			default:
				t.Errorf("%s unexpected public key %q", lang, k)
			}
		}
	}
}

func TestLengthRulesAndAttempts(t *testing.T) {
	p := New()
	cases := []struct {
		length   int
		strength string
		want     int
	}{
		{4, providers.StrengthInteractive, 4},
		{8, providers.StrengthInteractive, 8},
		{4, providers.StrengthStrong, 5},
		{8, providers.StrengthStrong, 8},
		{2, providers.StrengthInteractive, 4},
		{20, providers.StrengthInteractive, 8},
	}
	for _, tc := range cases {
		res, pub, _, _ := create(t, p, input("en", tc.length, tc.strength, 4))
		code := res.Secret.(secretPayload).Code
		if len(code) != tc.want {
			t.Errorf("length=%d strength=%s code len=%d want %d", tc.length, tc.strength, len(code), tc.want)
		}
		if pub.Length != tc.want {
			t.Errorf("public length=%d want %d", pub.Length, tc.want)
		}
		if res.MaxAttempts != 4 {
			t.Errorf("MaxAttempts=%d want 4", res.MaxAttempts)
		}
	}
}

func TestUnsupportedLanguage(t *testing.T) {
	p := New()
	for _, lang := range []string{"xx", "ja", ""} {
		if _, err := p.Create(context.Background(), input(lang, 5, providers.StrengthInteractive, 3)); err == nil {
			t.Errorf("language %q should be rejected", lang)
		}
	}
}

func TestVerify(t *testing.T) {
	p := New()
	for _, lang := range domain.AudioLanguages {
		res, _, _, secJSON := create(t, p, input(lang, 5, providers.StrengthInteractive, 3))
		code := res.Secret.(secretPayload).Code
		ch := &domain.Challenge{Payload: secJSON}
		check := func(raw string) providers.VerifyResult {
			t.Helper()
			vr, err := p.Verify(context.Background(), providers.VerifyInput{Challenge: ch, Answer: json.RawMessage(raw)})
			if err != nil {
				t.Fatalf("%s verify %s: %v", lang, raw, err)
			}
			return vr
		}
		marshal := func(s string) string {
			b, _ := json.Marshal(s)
			return string(b)
		}
		spaced := strings.Join(strings.Split(code, ""), " ")
		hyphen := strings.Join(strings.Split(code, ""), "-")
		for _, raw := range []string{
			marshal(code),
			marshal(" " + code + " "),
			marshal(spaced),
			marshal(strings.Join(strings.Split(code, ""), " - ")),
			marshal(hyphen),
		} {
			if vr := check(raw); !vr.Correct || vr.Reason != "ok" {
				t.Errorf("%s answer %s: got %+v", lang, raw, vr)
			}
		}
		wrong := code[:len(code)-1] + string('0'+(code[len(code)-1]-'0'+1)%10)
		if vr := check(marshal(wrong)); vr.Correct || vr.Reason != "incorrect" {
			t.Errorf("%s wrong code %s: got %+v", lang, wrong, vr)
		}
		for _, bad := range []string{``, `""`, `"   "`, `"abc"`, `"12a45"`, `12345`, `true`, `null`, `[]`, `{}`, `["` + code + `"]`} {
			vr := check(bad)
			if vr.Correct {
				t.Errorf("%s malformed %q accepted: %+v", lang, bad, vr)
			}
			if vr.Reason != "malformed" && vr.Reason != "incorrect" {
				t.Errorf("%s malformed %q reason=%q", lang, bad, vr.Reason)
			}
		}
		long := strings.Repeat("1", 40)
		if vr := check(marshal(long)); vr.Correct || vr.Reason != "malformed" {
			t.Errorf("%s long answer: %+v", lang, vr)
		}
	}
}

func TestConcurrentCreate(t *testing.T) {
	p := New()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		lang := domain.AudioLanguages[i%len(domain.AudioLanguages)]
		go func(lang string) {
			defer wg.Done()
			if _, err := p.Create(context.Background(), input(lang, 4, providers.StrengthInteractive, 3)); err != nil {
				errs <- err
			}
		}(lang)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent create: %v", err)
	}
}
