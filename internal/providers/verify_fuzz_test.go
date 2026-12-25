package providers_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
	"github.com/vaproh/verity/internal/providers/arithmetic"
	"github.com/vaproh/verity/internal/providers/audio"
	"github.com/vaproh/verity/internal/providers/image"
	"github.com/vaproh/verity/internal/providers/pow"
	"github.com/vaproh/verity/internal/providers/text"
)

// FuzzProviderVerify feeds arbitrary secret payloads and answers to every
// provider's Verify. It asserts that untrusted input never panics and that a
// correct verdict is only ever returned without error for a well-formed
// challenge.
func FuzzProviderVerify(f *testing.F) {
	ps := []providers.Provider{pow.New(), arithmetic.New(), image.New(), text.New(), audio.New()}

	f.Add([]byte(`{"answer":42}`), []byte(`"42"`))
	f.Add([]byte(`{"answer":42}`), []byte(`42`))
	f.Add([]byte(`{"code":"AB3K9"}`), []byte(`"ab3k9"`))
	f.Add([]byte(`{"code":"48372"}`), []byte(`"48372"`))
	f.Add([]byte(`{"mode":"select_category","answer":["t1","t3"]}`), []byte(`["t1","t3"]`))
	f.Add([]byte(`{"challenge":"abc","difficulty":10,"session":"ses_x","expires_at":1767225600}`), []byte(`"12345"`))
	f.Add([]byte(`not json`), []byte(`null`))
	f.Add([]byte(`{}`), []byte(`{"nested":{"answer":["t0"]}}`))
	f.Add([]byte(`[]`), []byte(`[]`))
	f.Add([]byte(``), []byte(``))

	f.Fuzz(func(t *testing.T, payload, answer []byte) {
		ch := &domain.Challenge{
			ID: "chl_fuzz", Provider: "fuzz", State: domain.StateVerifying,
			Payload: json.RawMessage(payload), PublicPayload: json.RawMessage(`{}`),
			MaxAttempts: 3, Attempts: 1, Difficulty: 10,
		}
		for _, p := range ps {
			res, err := p.Verify(context.Background(), providers.VerifyInput{
				Challenge: ch, Answer: json.RawMessage(answer),
			})
			if err != nil {
				if res.Correct {
					t.Fatalf("%s: returned Correct=true together with an error: %v", p.Type(), err)
				}
				continue
			}
			if res.Correct && res.Reason != "ok" {
				t.Fatalf("%s: Correct=true with reason %q", p.Type(), res.Reason)
			}
			if !res.Correct && res.Reason == "" {
				t.Fatalf("%s: incorrect result without a reason", p.Type())
			}
		}
	})
}
