package pow

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/providers"
)

func testInput(difficulty int, strength string) providers.CreateInput {
	now := time.Unix(1767225600, 0)
	return providers.CreateInput{
		ChallengeID: "chl_test", SiteID: "site_test", SessionID: "ses_abc123",
		Action: "signup", Strength: strength, ExpiresAt: now.Add(2 * time.Minute), Now: now,
		Config: domain.ChallengeConfig{PoW: domain.PoWConfig{Difficulty: difficulty}},
	}
}

func verifyWith(t *testing.T, res *providers.CreateResult, answerJSON string) providers.VerifyResult {
	t.Helper()
	secret, err := json.Marshal(res.Secret)
	if err != nil {
		t.Fatal(err)
	}
	vr, err := New().Verify(context.Background(), providers.VerifyInput{
		Challenge: &domain.Challenge{Payload: secret}, Answer: json.RawMessage(answerJSON),
		Now: time.Unix(1767225600, 0),
	})
	if err != nil {
		t.Fatalf("verify error: %v", err)
	}
	return vr
}

func TestCreatePublicPayload(t *testing.T) {
	p := New()
	if p.Type() != "pow" {
		t.Fatalf("type = %q", p.Type())
	}
	res, err := p.Create(context.Background(), testInput(8, providers.StrengthInteractive))
	if err != nil {
		t.Fatal(err)
	}
	if res.MaxAttempts != 2 || res.Difficulty != 8 {
		t.Fatalf("unexpected result %+v", res)
	}
	pubJSON, _ := json.Marshal(res.Public)
	var pub publicPayload
	if err := json.Unmarshal(pubJSON, &pub); err != nil {
		t.Fatal(err)
	}
	if pub.Algorithm != pq.PoWAlgorithm {
		t.Errorf("algorithm = %q", pub.Algorithm)
	}
	if raw, err := base64.RawURLEncoding.DecodeString(pub.Challenge); err != nil || len(raw) != 16 {
		t.Errorf("challenge not 16 random bytes b64url: %v len=%d", err, len(raw))
	}
	if pub.Difficulty != 8 || pub.ExpiresAt != time.Unix(1767225600, 0).Add(2*time.Minute).Unix() || pub.Session != "ses_abc123" {
		t.Errorf("unexpected payload %+v", pub)
	}
	if pub.Salt == "" || pub.MemoryKiB != pq.PowMemoryKiB(8) || pub.Time != pq.PoWTime || pub.Threads != pq.PoWThreads {
		t.Errorf("missing pow parameters: %+v", pub)
	}
	if strings.Contains(string(pubJSON), `"answer"`) || strings.Contains(string(pubJSON), `"secret"`) {
		t.Errorf("public payload leaks secret fields: %s", pubJSON)
	}
	res2, _ := p.Create(context.Background(), testInput(8, providers.StrengthInteractive))
	if res2.Public.(publicPayload).Challenge == pub.Challenge {
		t.Error("challenge repeated")
	}
}

func TestDifficultyBounds(t *testing.T) {
	cases := []struct {
		strength   string
		difficulty int
		want       int
	}{
		{providers.StrengthInteractive, 8, 8},
		{providers.StrengthStrong, 8, 9},
		{providers.StrengthInteractive, 1, 4},
		{providers.StrengthInteractive, 99, 12},
		{providers.StrengthStrong, 12, 12},
	}
	for _, tc := range cases {
		res, err := New().Create(context.Background(), testInput(tc.difficulty, tc.strength))
		if err != nil {
			t.Fatal(err)
		}
		if res.Difficulty != tc.want || res.Public.(publicPayload).Difficulty != tc.want {
			t.Errorf("base=%d strength=%s: got %d want %d", tc.difficulty, tc.strength, res.Difficulty, tc.want)
		}
	}
}

func TestVerifyCorrectAndWrong(t *testing.T) {
	p := New()
	res, err := p.Create(context.Background(), testInput(4, providers.StrengthInteractive))
	if err != nil {
		t.Fatal(err)
	}
	pub := res.Public.(publicPayload)
	msg := "verity-pow-v3:" + pub.Challenge + ":" + pub.Session + ":" + itoa(pub.ExpiresAt)
	nonce := pq.PowNonce(pq.PowDigest(msg, pub.Challenge+":"+pub.Session, pub.Difficulty))
	for _, answer := range []string{
		`"` + nonce + `"`, nonce, `" ` + nonce + ` "`,
	} {
		vr := verifyWith(t, res, answer)
		if !vr.Correct || vr.Reason != "ok" {
			t.Errorf("answer %s: got %+v", answer, vr)
		}
	}
	wrong := "99999999999999999999"
	if wrong == nonce {
		wrong = "99999999999999999998"
	}
	vr := verifyWith(t, res, `"`+wrong+`"`)
	if vr.Correct || vr.Reason != "incorrect" {
		t.Errorf("wrong nonce: got %+v", vr)
	}
	for _, a := range []string{`""`, `"   "`, `"abc"`, `"+1"`, `"-1"`, `"1.5"`, `"1e3"`, `"0x10"`, `true`, `false`, `null`, `[]`, `{}`, `[1]`, `"000` + nonce + `"`} {
		vr := verifyWith(t, res, a)
		if vr.Correct {
			t.Errorf("answer %s verified, want rejection", a)
			continue
		}
		if a == `""` || a == `"   "` || a == `"abc"` || a == `"+1"` || a == `"-1"` || a == `"1.5"` || a == `"1e3"` || a == `"0x10"` || a == `true` || a == `false` || a == `null` || a == `[]` || a == `{}` || a == `[1]` {
			if vr.Reason != "malformed" {
				t.Errorf("answer %s: reason %q, want malformed", a, vr.Reason)
			}
		}
	}
}

func TestTamperedBindingFails(t *testing.T) {
	p := New()
	res, _ := p.Create(context.Background(), testInput(4, providers.StrengthInteractive))
	pub := res.Public.(publicPayload)
	msg := "verity-pow-v3:" + pub.Challenge + ":" + pub.Session + ":" + itoa(pub.ExpiresAt)
	nonce := pq.PowNonce(pq.PowDigest(msg, pub.Challenge+":"+pub.Session, pub.Difficulty))
	secret, _ := json.Marshal(secretPayload{Challenge: pub.Challenge, Difficulty: pub.Difficulty, Session: "other-session", ExpiresAt: pub.ExpiresAt})
	vr, err := p.Verify(context.Background(), providers.VerifyInput{
		Challenge: &domain.Challenge{Payload: secret}, Answer: json.RawMessage(`"` + nonce + `"`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if vr.Correct {
		t.Error("proof bound to different session verified")
	}
}

func TestPublicJSONHasNoSecretAnswerValue(t *testing.T) {
	res, _ := New().Create(context.Background(), testInput(4, providers.StrengthInteractive))
	pubJSON, _ := json.Marshal(res.Public)
	if bytes.Contains(pubJSON, []byte(`"nonce"`)) {
		t.Errorf("unexpected nonce field: %s", pubJSON)
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [24]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
