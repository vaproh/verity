// Package pow implements the proof-of-work challenge provider.
package pow

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

// Provider implements providers.Provider for proof-of-work challenges.
type Provider struct{}

var _ providers.Provider = (*Provider)(nil)

// New returns a new proof-of-work provider.
func New() *Provider { return &Provider{} }

// Type returns the provider identifier.
func (*Provider) Type() string { return domain.ProviderPoW }

type publicPayload struct {
	Algorithm  string `json:"algorithm"`
	Challenge  string `json:"challenge"`
	Difficulty int    `json:"difficulty"`
	ExpiresAt  int64  `json:"expires_at"`
	Session    string `json:"session"`
}

type secretPayload struct {
	Challenge  string `json:"challenge"`
	Difficulty int    `json:"difficulty"`
	Session    string `json:"session"`
	ExpiresAt  int64  `json:"expires_at"`
}

// Create builds a random proof-of-work challenge.
func (*Provider) Create(ctx context.Context, in providers.CreateInput) (*providers.CreateResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("pow: random challenge: %w", err)
	}
	challenge := base64.RawURLEncoding.EncodeToString(raw)
	difficulty := in.Config.PoW.Difficulty
	if in.Strength == providers.StrengthStrong {
		difficulty += 4
	}
	if difficulty < 10 {
		difficulty = 10
	}
	if difficulty > 26 {
		difficulty = 26
	}
	expiresAt := in.ExpiresAt.Unix()
	session := in.SessionID

	pub := publicPayload{
		Algorithm:  "sha256-leading-zero-bits",
		Challenge:  challenge,
		Difficulty: difficulty,
		ExpiresAt:  expiresAt,
		Session:    session,
	}
	sec := secretPayload{
		Challenge:  challenge,
		Difficulty: difficulty,
		Session:    session,
		ExpiresAt:  expiresAt,
	}
	return &providers.CreateResult{
		Public:      pub,
		Secret:      sec,
		MaxAttempts: 2,
		Difficulty:  difficulty,
	}, nil
}

// Verify checks a nonce against the stored proof-of-work binding.
func (*Provider) Verify(ctx context.Context, in providers.VerifyInput) (providers.VerifyResult, error) {
	if err := ctx.Err(); err != nil {
		return providers.VerifyResult{}, err
	}
	if in.Challenge == nil {
		return providers.VerifyResult{}, errors.New("pow: missing challenge")
	}
	var sec secretPayload
	if err := json.Unmarshal(in.Challenge.Payload, &sec); err != nil {
		return providers.VerifyResult{}, fmt.Errorf("pow: decode secret: %w", err)
	}
	if sec.Challenge == "" || sec.Difficulty < 1 || sec.Difficulty > 256 {
		return providers.VerifyResult{}, errors.New("pow: invalid secret payload")
	}

	text, ok := answerText(in.Answer)
	if !ok {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	text = strings.TrimSpace(text)
	if len(text) == 0 || len(text) > 10 {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
		}
	}
	n, err := strconv.ParseUint(text, 10, 32)
	if err != nil {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}

	canonical := strconv.FormatUint(n, 10)
	msg := "verity-pow-v1:" + sec.Challenge + ":" + sec.Session + ":" + strconv.FormatInt(sec.ExpiresAt, 10) + ":" + canonical
	sum := sha256.Sum256([]byte(msg))
	if !leadingZeroBits(sum[:], sec.Difficulty) {
		return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
	}
	return providers.VerifyResult{Correct: true, Reason: "ok"}, nil
}

// answerText accepts a JSON string or a decimal JSON number.
func answerText(raw json.RawMessage) (string, bool) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return "", false
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return "", false
		}
		return s, true
	}
	// A bare number: reject floats, exponents and non-digits.
	for _, c := range b {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return string(b), true
}

func leadingZeroBits(sum []byte, bits int) bool {
	full := bits / 8
	for i := 0; i < full; i++ {
		if sum[i] != 0 {
			return false
		}
	}
	rem := bits % 8
	if rem == 0 {
		return true
	}
	return sum[full]>>(8-rem) == 0
}
