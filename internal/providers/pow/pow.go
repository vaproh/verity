// Package pow implements the memory-bound Argon2id proof-of-work provider.
package pow

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/pq"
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
	Salt       string `json:"salt"`
	MemoryKiB  uint32 `json:"m_kib"`
	Time       uint32 `json:"time"`
	Threads    uint32 `json:"threads"`
}

type secretPayload struct {
	Challenge  string `json:"challenge"`
	Difficulty int    `json:"difficulty"`
	Session    string `json:"session"`
	ExpiresAt  int64  `json:"expires_at"`
}

func clampDifficulty(d int) int {
	if d < pq.PoWMinDifficulty {
		return pq.PoWMinDifficulty
	}
	if d > pq.PoWMaxDifficulty {
		return pq.PoWMaxDifficulty
	}
	return d
}

func powMessage(challenge, session string, expiresAt int64) string {
	return "verity-pow-v3:" + challenge + ":" + session + ":" + strconv.FormatInt(expiresAt, 10)
}

// Create builds a random memory-bound Argon2id proof-of-work challenge.
func (*Provider) Create(ctx context.Context, in providers.CreateInput) (*providers.CreateResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("pow: random challenge: %w", err)
	}
	challenge := base64.RawURLEncoding.EncodeToString(raw)
	difficulty := clampDifficulty(in.Config.PoW.Difficulty)
	if in.Strength == providers.StrengthStrong {
		difficulty = clampDifficulty(difficulty + 1)
	}
	expiresAt := in.ExpiresAt.Unix()
	session := in.SessionID
	pub := publicPayload{
		Algorithm: pq.PoWAlgorithm, Challenge: challenge, Difficulty: difficulty,
		ExpiresAt: expiresAt, Session: session,
		Salt:      base64.RawURLEncoding.EncodeToString(pq.PowSalt(challenge + ":" + session)),
		MemoryKiB: pq.PowMemoryKiB(difficulty), Time: pq.PoWTime, Threads: pq.PoWThreads,
	}
	sec := secretPayload{Challenge: challenge, Difficulty: difficulty, Session: session, ExpiresAt: expiresAt}
	return &providers.CreateResult{Public: pub, Secret: sec, MaxAttempts: 2, Difficulty: difficulty}, nil
}

// Verify checks the decimal Argon2id proof against the stored challenge binding.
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
	if sec.Challenge == "" || sec.Difficulty < pq.PoWMinDifficulty || sec.Difficulty > pq.PoWMaxDifficulty {
		return providers.VerifyResult{}, errors.New("pow: invalid secret payload")
	}
	text, ok := answerText(in.Answer)
	if !ok {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	text = strings.TrimSpace(text)
	if len(text) == 0 || len(text) > 20 {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
		}
	}
	msg := powMessage(sec.Challenge, sec.Session, sec.ExpiresAt)
	good, err := pq.VerifyPow(ctx, msg, sec.Challenge+":"+sec.Session, sec.Difficulty, text)
	if err != nil {
		return providers.VerifyResult{}, err
	}
	if !good {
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
	for _, c := range b {
		if c < '0' || c > '9' {
			return "", false
		}
	}
	return string(b), true
}
