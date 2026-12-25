package arithmetic

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

func input(diff string, ops []string, strength string) providers.CreateInput {
	return providers.CreateInput{
		ChallengeID: "chl_arith",
		SiteID:      "site_1",
		SessionID:   "ses_1",
		Strength:    strength,
		Config: domain.ChallengeConfig{
			Arithmetic: domain.ArithmeticConfig{Operations: ops, Difficulty: diff},
		},
	}
}

var exprRe = regexp.MustCompile(`^(\d+) ([+\-*]) (\d+)$`)

func parseExpr(t *testing.T, expr string) (int, string, int, int) {
	t.Helper()
	m := exprRe.FindStringSubmatch(expr)
	if m == nil {
		t.Fatalf("bad expression %q", expr)
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[3])
	op := m[2]
	ans := 0
	switch op {
	case "+":
		ans = a + b
	case "-":
		if a < b {
			t.Fatalf("negative subtraction: %q", expr)
		}
		ans = a - b
	case "*":
		ans = a * b
	}
	return a, op, b, ans
}

func verify(t *testing.T, res *providers.CreateResult, answer string) providers.VerifyResult {
	t.Helper()
	sec, err := json.Marshal(res.Secret)
	if err != nil {
		t.Fatal(err)
	}
	vr, err := New().Verify(context.Background(), providers.VerifyInput{
		Challenge: &domain.Challenge{Payload: sec},
		Answer:    json.RawMessage(answer),
	})
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return vr
}

func TestCreateRangesPerDifficulty(t *testing.T) {
	type bounds struct{ lo, hi int }
	cases := []struct {
		diff string
		add  bounds
		mul  [2]bounds
	}{
		{"easy", bounds{2, 20}, [2]bounds{{2, 9}, {2, 9}}},
		{"medium", bounds{10, 99}, [2]bounds{{10, 99}, {2, 9}}},
		{"hard", bounds{100, 999}, [2]bounds{{10, 99}, {10, 99}}},
	}
	p := New()
	if p.Type() != "arithmetic" {
		t.Fatalf("type=%q", p.Type())
	}
	for _, tc := range cases {
		seen := map[string]bool{}
		for i := 0; i < 120; i++ {
			res, err := p.Create(context.Background(), input(tc.diff, []string{"add", "sub", "mul"}, providers.StrengthInteractive))
			if err != nil {
				t.Fatal(err)
			}
			if res.MaxAttempts != 3 {
				t.Fatalf("MaxAttempts=%d", res.MaxAttempts)
			}
			pub := res.Public.(publicPayload)
			a, op, b, ans := parseExpr(t, pub.Expression)
			seen[op] = true
			switch op {
			case "+", "-":
				if a < tc.add.lo || a > tc.add.hi || b < tc.add.lo || b > tc.add.hi {
					t.Fatalf("%s operand out of range: %q", tc.diff, pub.Expression)
				}
			case "*":
				if a < tc.mul[0].lo || a > tc.mul[0].hi || b < tc.mul[1].lo || b > tc.mul[1].hi {
					t.Fatalf("%s mul operand out of range: %q", tc.diff, pub.Expression)
				}
			}
			sec := res.Secret.(secretPayload)
			if sec.Answer != ans {
				t.Fatalf("secret answer %d != computed %d for %q", sec.Answer, ans, pub.Expression)
			}
		}
		if len(seen) != 3 {
			t.Errorf("%s did not produce all operations: %v", tc.diff, seen)
		}
	}
}

func TestStrengthAndOperations(t *testing.T) {
	p := New()
	// Strong bumps easy -> medium (add operands 10..99).
	for i := 0; i < 60; i++ {
		res, err := p.Create(context.Background(), input("easy", []string{"add"}, providers.StrengthStrong))
		if err != nil {
			t.Fatal(err)
		}
		a, op, b, _ := parseExpr(t, res.Public.(publicPayload).Expression)
		if op != "+" {
			t.Fatalf("op=%q", op)
		}
		if a < 10 || a > 99 || b < 10 || b > 99 {
			t.Fatalf("strong easy add not medium range: %d + %d", a, b)
		}
	}
	// Strong bumps medium -> hard (mul 10..99 x 10..99).
	for i := 0; i < 60; i++ {
		res, err := p.Create(context.Background(), input("medium", []string{"mul"}, providers.StrengthStrong))
		if err != nil {
			t.Fatal(err)
		}
		a, op, b, _ := parseExpr(t, res.Public.(publicPayload).Expression)
		if op != "*" {
			t.Fatalf("op=%q", op)
		}
		if a < 10 || a > 99 || b < 10 || b > 99 {
			t.Fatalf("strong medium mul not hard range: %d * %d", a, b)
		}
	}
	// Strong hard stays hard.
	res, err := p.Create(context.Background(), input("hard", []string{"sub"}, providers.StrengthStrong))
	if err != nil {
		t.Fatal(err)
	}
	a, op, b, _ := parseExpr(t, res.Public.(publicPayload).Expression)
	if op != "-" || a < 100 || a > 999 || b < 100 || b > 999 {
		t.Fatalf("strong hard sub out of range: %d - %d", a, b)
	}
	// Empty operations falls back to all three.
	seen := map[string]bool{}
	for i := 0; i < 60; i++ {
		res, err := p.Create(context.Background(), input("easy", nil, providers.StrengthInteractive))
		if err != nil {
			t.Fatal(err)
		}
		_, op, _, _ := parseExpr(t, res.Public.(publicPayload).Expression)
		seen[op] = true
	}
	if len(seen) != 3 {
		t.Errorf("empty ops fallback did not cover all: %v", seen)
	}
}

func TestPublicPayloadHidesSecret(t *testing.T) {
	p := New()
	for i := 0; i < 30; i++ {
		res, err := p.Create(context.Background(), input("hard", []string{"add", "sub", "mul"}, providers.StrengthInteractive))
		if err != nil {
			t.Fatal(err)
		}
		pubJSON, _ := json.Marshal(res.Public)
		sec := res.Secret.(secretPayload)
		var m map[string]any
		if err := json.Unmarshal(pubJSON, &m); err != nil {
			t.Fatal(err)
		}
		if len(m) != 1 {
			t.Fatalf("unexpected public keys: %v", m)
		}
		if _, ok := m["expression"]; !ok {
			t.Fatalf("missing expression: %s", pubJSON)
		}
		if strings.Contains(string(pubJSON), `"answer"`) {
			t.Fatalf("public payload contains answer key: %s", pubJSON)
		}
		if strings.Contains(string(pubJSON), fmt.Sprintf(`"answer":%d`, sec.Answer)) {
			t.Fatalf("public payload contains secret answer: %s", pubJSON)
		}
	}
}

func TestVerify(t *testing.T) {
	p := New()
	res, err := p.Create(context.Background(), input("easy", []string{"add"}, providers.StrengthInteractive))
	if err != nil {
		t.Fatal(err)
	}
	ans := res.Secret.(secretPayload).Answer
	for _, raw := range []string{
		fmt.Sprint(ans),
		fmt.Sprintf("%q", fmt.Sprint(ans)),
		fmt.Sprintf("%q", fmt.Sprintf("  %d  ", ans)),
	} {
		vr := verify(t, res, raw)
		if !vr.Correct || vr.Reason != "ok" {
			t.Errorf("answer %s: got %+v", raw, vr)
		}
	}
	vr := verify(t, res, fmt.Sprint(ans+1))
	if vr.Correct || vr.Reason != "incorrect" {
		t.Errorf("wrong int: %+v", vr)
	}
	vr = verify(t, res, fmt.Sprintf("%q", fmt.Sprint(ans+1)))
	if vr.Correct || vr.Reason != "incorrect" {
		t.Errorf("wrong string: %+v", vr)
	}
	malformed := []string{
		`""`, `"   "`, `"abc"`, `"+"`, `"+5"`, `"-"`, `"1 2"`, `"12.5"`, `"1e2"`,
		`12.5`, `1e2`, `true`, `false`, `null`, `[]`, `{}`,
		`"999999999999999999999999"`, `"12345678901234567890"`,
	}
	for _, raw := range malformed {
		vr := verify(t, res, raw)
		if vr.Correct || vr.Reason != "malformed" {
			t.Errorf("malformed %s: got %+v", raw, vr)
		}
	}
	// Reject an absurd bare number.
	vr = verify(t, res, strings.Repeat("9", 30))
	if vr.Correct || vr.Reason != "malformed" {
		t.Errorf("absurd number: %+v", vr)
	}
	// Negative bare number is parsed as int but is incorrect for non-negative answers.
	vr = verify(t, res, fmt.Sprintf("%d", -ans-1))
	if vr.Correct {
		t.Errorf("negative should be wrong: %+v", vr)
	}
}
