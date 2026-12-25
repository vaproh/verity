package pow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

func testInput(difficulty int, strength string) providers.CreateInput {
	now := time.Unix(1767225600, 0)
	return providers.CreateInput{
		ChallengeID: "chl_test",
		SiteID:      "site_test",
		SessionID:   "ses_abc123",
		Action:      "signup",
		Strength:    strength,
		ExpiresAt:   now.Add(2 * time.Minute),
		Now:         now,
		Config: domain.ChallengeConfig{
			PoW: domain.PoWConfig{Difficulty: difficulty},
		},
	}
}

func verifyWith(t *testing.T, res *providers.CreateResult, answerJSON string) providers.VerifyResult {
	t.Helper()
	secret, err := json.Marshal(res.Secret)
	if err != nil {
		t.Fatal(err)
	}
	p := New()
	vr, err := p.Verify(context.Background(), providers.VerifyInput{
		Challenge: &domain.Challenge{Payload: secret},
		Answer:    json.RawMessage(answerJSON),
		Now:       time.Unix(1767225600, 0),
	})
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	return vr
}

func solve(challenge, session string, expiresAt int64, difficulty int) uint64 {
	for n := uint64(0); ; n++ {
		msg := fmt.Sprintf("verity-pow-v1:%s:%s:%d:%d", challenge, session, expiresAt, n)
		sum := sha256.Sum256([]byte(msg))
		ok := true
		for i := 0; i < difficulty; i++ {
			if sum[i/8]&(1<<(7-uint(i%8))) != 0 {
				ok = false
				break
			}
		}
		if ok {
			return n
		}
	}
}

func TestCreatePublicPayload(t *testing.T) {
	p := New()
	if p.Type() != "pow" {
		t.Fatalf("type = %q", p.Type())
	}
	res, err := p.Create(context.Background(), testInput(12, providers.StrengthInteractive))
	if err != nil {
		t.Fatal(err)
	}
	if res.MaxAttempts != 2 {
		t.Fatalf("MaxAttempts = %d, want 2", res.MaxAttempts)
	}
	if res.Difficulty != 12 {
		t.Fatalf("Difficulty = %d, want 12", res.Difficulty)
	}
	pubJSON, err := json.Marshal(res.Public)
	if err != nil {
		t.Fatal(err)
	}
	var pub publicPayload
	if err := json.Unmarshal(pubJSON, &pub); err != nil {
		t.Fatal(err)
	}
	if pub.Algorithm != "sha256-leading-zero-bits" {
		t.Errorf("algorithm = %q", pub.Algorithm)
	}
	raw, err := base64.RawURLEncoding.DecodeString(pub.Challenge)
	if err != nil || len(raw) != 16 {
		t.Errorf("challenge not 16 random bytes b64url: %v len=%d", err, len(raw))
	}
	if pub.Difficulty != 12 {
		t.Errorf("difficulty = %d", pub.Difficulty)
	}
	if pub.ExpiresAt != time.Unix(1767225600, 0).Add(2*time.Minute).Unix() {
		t.Errorf("expires_at = %d", pub.ExpiresAt)
	}
	if pub.Session != "ses_abc123" {
		t.Errorf("session = %q", pub.Session)
	}
	if strings.Contains(string(pubJSON), `"answer"`) || strings.Contains(string(pubJSON), `"secret"`) {
		t.Errorf("public payload leaks secret fields: %s", pubJSON)
	}
	// Two creates use different challenges.
	res2, err := p.Create(context.Background(), testInput(12, providers.StrengthInteractive))
	if err != nil {
		t.Fatal(err)
	}
	pub2 := res2.Public.(publicPayload)
	if pub2.Challenge == pub.Challenge {
		t.Error("challenge repeated")
	}
}

func TestDifficultyBounds(t *testing.T) {
	cases := []struct {
		strength   string
		difficulty int
		want       int
	}{
		{providers.StrengthInteractive, 18, 18},
		{providers.StrengthStrong, 18, 22},
		{providers.StrengthInteractive, 8, 10},
		{providers.StrengthInteractive, 26, 26},
		{providers.StrengthStrong, 25, 26},
		{providers.StrengthStrong, 10, 14},
	}
	for _, tc := range cases {
		res, err := New().Create(context.Background(), testInput(tc.difficulty, tc.strength))
		if err != nil {
			t.Fatal(err)
		}
		if res.Difficulty != tc.want {
			t.Errorf("base=%d strength=%s: difficulty=%d want %d", tc.difficulty, tc.strength, res.Difficulty, tc.want)
		}
		pub := res.Public.(publicPayload)
		if pub.Difficulty != tc.want {
			t.Errorf("public difficulty=%d want %d", pub.Difficulty, tc.want)
		}
	}
}

func TestVerifyCorrectAndWrong(t *testing.T) {
	p := New()
	res, err := p.Create(context.Background(), testInput(11, providers.StrengthInteractive))
	if err != nil {
		t.Fatal(err)
	}
	pub := res.Public.(publicPayload)
	nonce := solve(pub.Challenge, pub.Session, pub.ExpiresAt, pub.Difficulty)

	for _, answer := range []string{
		fmt.Sprintf("%q", fmt.Sprint(nonce)),
		fmt.Sprint(nonce),
		fmt.Sprintf("%q", fmt.Sprintf(" %d ", nonce)),
	} {
		vr := verifyWith(t, res, answer)
		if !vr.Correct || vr.Reason != "ok" {
			t.Errorf("answer %s: got %+v", answer, vr)
		}
	}

	// Find a nonce that does not satisfy the difficulty.
	bad := nonce + 1
	for {
		msg := fmt.Sprintf("verity-pow-v1:%s:%s:%d:%d", pub.Challenge, pub.Session, pub.ExpiresAt, bad)
		sum := sha256.Sum256([]byte(msg))
		if sum[0]&0xE0 != 0 { // 11 bits: check full prefix properly below
			// Rely on actual Verify verdict; break when clearly failing first byte.
			if sum[0] != 0 {
				break
			}
		}
		bad++
	}
	vr := verifyWith(t, res, fmt.Sprintf("%q", fmt.Sprint(bad)))
	if vr.Correct || vr.Reason != "incorrect" {
		t.Errorf("wrong nonce: got %+v", vr)
	}

	malformed := []string{
		`""`, `"   "`, `"abc"`, `"+1"`, `"-1"`, `"1.5"`, `"4294967296"`, `"99999999999"`,
		`"1e3"`, `"0x10"`, `true`, `false`, `null`, `[]`, `{}`, `[1]`,
	}
	for _, a := range malformed {
		vr := verifyWith(t, res, a)
		if vr.Correct || vr.Reason != "malformed" {
			t.Errorf("answer %s: got %+v, want malformed", a, vr)
		}
	}

	// Leading zeros canonicalize to the same decimal nonce.
	vr = verifyWith(t, res, fmt.Sprintf("%q", "000"+fmt.Sprint(nonce)))
	if !vr.Correct {
		t.Errorf("leading zeros should canonicalize: %+v", vr)
	}
}

func TestTamperedBindingFails(t *testing.T) {
	p := New()
	res, err := p.Create(context.Background(), testInput(10, providers.StrengthInteractive))
	if err != nil {
		t.Fatal(err)
	}
	pub := res.Public.(publicPayload)
	nonce := solve(pub.Challenge, pub.Session, pub.ExpiresAt, pub.Difficulty)

	secret, _ := json.Marshal(secretPayload{
		Challenge:  pub.Challenge,
		Difficulty: pub.Difficulty,
		Session:    "other-session",
		ExpiresAt:  pub.ExpiresAt,
	})
	vr, err := p.Verify(context.Background(), providers.VerifyInput{
		Challenge: &domain.Challenge{Payload: secret},
		Answer:    json.RawMessage(fmt.Sprintf("%q", fmt.Sprint(nonce))),
	})
	if err != nil {
		t.Fatal(err)
	}
	if vr.Correct {
		t.Error("nonce bound to different session must not verify")
	}
}

func TestPublicJSONHasNoSecretAnswerValue(t *testing.T) {
	res, err := New().Create(context.Background(), testInput(10, providers.StrengthInteractive))
	if err != nil {
		t.Fatal(err)
	}
	pubJSON, _ := json.Marshal(res.Public)
	if bytes.Contains(pubJSON, []byte(`"nonce"`)) {
		t.Errorf("unexpected nonce field: %s", pubJSON)
	}
}
