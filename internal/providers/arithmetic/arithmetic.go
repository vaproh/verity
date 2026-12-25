// Package arithmetic implements the arithmetic challenge provider.
package arithmetic

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

// Provider implements providers.Provider for arithmetic challenges.
type Provider struct{}

var _ providers.Provider = (*Provider)(nil)

// New returns a new arithmetic provider.
func New() *Provider { return &Provider{} }

// Type returns the provider identifier.
func (*Provider) Type() string { return domain.ProviderArithmetic }

type publicPayload struct {
	Expression string `json:"expression"`
}

type secretPayload struct {
	Answer int `json:"answer"`
}

// Create builds a random arithmetic expression.
func (*Provider) Create(ctx context.Context, in providers.CreateInput) (*providers.CreateResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ops := make([]string, 0, 3)
	seen := map[string]bool{}
	for _, op := range in.Config.Arithmetic.Operations {
		if (op == "add" || op == "sub" || op == "mul") && !seen[op] {
			seen[op] = true
			ops = append(ops, op)
		}
	}
	if len(ops) == 0 {
		ops = []string{"add", "sub", "mul"}
	}

	level := 0
	switch in.Config.Arithmetic.Difficulty {
	case "medium":
		level = 1
	case "hard":
		level = 2
	}
	if in.Strength == providers.StrengthStrong && level < 2 {
		level++
	}

	opIdx, err := randInt(len(ops))
	if err != nil {
		return nil, fmt.Errorf("arithmetic: choose operation: %w", err)
	}
	op := ops[opIdx]

	var a, b, ans int
	var symbol string
	switch op {
	case "add", "sub":
		lo, hi := 2, 20
		if level == 1 {
			lo, hi = 10, 99
		} else if level == 2 {
			lo, hi = 100, 999
		}
		x, err := randRange(lo, hi+1)
		if err != nil {
			return nil, fmt.Errorf("arithmetic: rand: %w", err)
		}
		y, err := randRange(lo, hi+1)
		if err != nil {
			return nil, fmt.Errorf("arithmetic: rand: %w", err)
		}
		a, b = x, y
		if op == "add" {
			symbol = "+"
			ans = a + b
		} else {
			symbol = "-"
			if a < b {
				a, b = b, a
			}
			ans = a - b
		}
	case "mul":
		var aLo, aHi, bLo, bHi int
		switch level {
		case 0:
			aLo, aHi, bLo, bHi = 2, 9, 2, 9
		case 1:
			aLo, aHi, bLo, bHi = 10, 99, 2, 9
		default:
			aLo, aHi, bLo, bHi = 10, 99, 10, 99
		}
		var err error
		a, err = randRange(aLo, aHi+1)
		if err != nil {
			return nil, fmt.Errorf("arithmetic: rand: %w", err)
		}
		b, err = randRange(bLo, bHi+1)
		if err != nil {
			return nil, fmt.Errorf("arithmetic: rand: %w", err)
		}
		symbol = "*"
		ans = a * b
	}

	expr := fmt.Sprintf("%d %s %d", a, symbol, b)
	return &providers.CreateResult{
		Public:      publicPayload{Expression: expr},
		Secret:      secretPayload{Answer: ans},
		MaxAttempts: 3,
	}, nil
}

// Verify compares the submitted integer with the stored answer.
func (*Provider) Verify(ctx context.Context, in providers.VerifyInput) (providers.VerifyResult, error) {
	if err := ctx.Err(); err != nil {
		return providers.VerifyResult{}, err
	}
	if in.Challenge == nil {
		return providers.VerifyResult{}, errors.New("arithmetic: missing challenge")
	}
	var sec secretPayload
	if err := json.Unmarshal(in.Challenge.Payload, &sec); err != nil {
		return providers.VerifyResult{}, fmt.Errorf("arithmetic: decode secret: %w", err)
	}
	value, ok := parseAnswer(in.Answer)
	if !ok {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	if value != int64(sec.Answer) {
		return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
	}
	return providers.VerifyResult{Correct: true, Reason: "ok"}, nil
}

// parseAnswer accepts a JSON integer or a string containing an integer.
func parseAnswer(raw json.RawMessage) (int64, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return 0, false
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return 0, false
		}
		s = strings.TrimSpace(s)
		if len(s) == 0 || len(s) > 18 {
			return 0, false
		}
		start := 0
		if s[0] == '-' {
			if len(s) == 1 {
				return 0, false
			}
			start = 1
		}
		for i := start; i < len(s); i++ {
			if s[i] < '0' || s[i] > '9' {
				return 0, false
			}
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	// Bare JSON value must be an integer (no fraction or exponent).
	start := 0
	if b[0] == '-' {
		if len(b) == 1 {
			return 0, false
		}
		start = 1
	}
	if len(b)-start > 18 {
		return 0, false
	}
	for i := start; i < len(b); i++ {
		if b[i] < '0' || b[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func randInt(n int) (int, error) {
	if n <= 0 {
		return 0, errors.New("empty range")
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

func randRange(lo, hi int) (int, error) {
	v, err := randInt(hi - lo)
	if err != nil {
		return 0, err
	}
	return lo + v, nil
}
