package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/providers/cognitive"
)

func TestCognitiveChallengeRoundTrip(t *testing.T) {
	a := newAPITestWithProviders(t, func(c *config.Config) { c.Env = "development" }, cognitive.New())
	csrf := a.login()
	site := a.createSite(csrf, "cognitive-e2e", map[string]any{
		"challenge": map[string]any{
			"force_challenge": "cognitive",
			"cognitive":       map[string]any{"families": []string{"path_trace"}, "chain": 1, "max_attempts": 3},
		},
	})
	headers := chromeHeaders("https://app.example.com")
	payload := chromePayload(site.PublicKey)
	payload["action"] = "signup"
	resp, data := a.json("POST", "/api/v1/challenges", payload, headers)
	expectStatus(t, resp, data, 200)
	m := decode(t, data)
	if m["status"] != "challenge" {
		t.Fatalf("expected challenge, got %s", data)
	}
	ch := m["challenge"].(map[string]any)
	if ch["type"] != "cognitive" {
		t.Fatalf("challenge type = %v", ch["type"])
	}
	pubPayload, _ := json.Marshal(ch["payload"])
	if strings.Contains(string(pubPayload), `"target`) || strings.Contains(string(pubPayload), `"angle"`) {
		t.Fatalf("public payload leaks answer fields: %s", pubPayload)
	}
	chID := ch["id"].(string)
	session := m["session"].(string)
	stored, err := a.store.GetChallenge(context.Background(), chID)
	if err != nil {
		t.Fatal(err)
	}
	var secret struct {
		Steps []struct {
			Family string  `json:"family"`
			Target []int   `json:"target"`
			Width  int     `json:"width"`
			Height int     `json:"height"`
			Angle  float64 `json:"angle"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(stored.Payload, &secret); err != nil || len(secret.Steps) != 1 || len(secret.Steps[0].Target) != 2 {
		t.Fatalf("secret payload = %s, err=%v", stored.Payload, err)
	}
	step := secret.Steps[0]
	ans := map[string]any{"steps": []any{map[string]any{"points": [][]float64{{float64(step.Target[0]) / float64(step.Width), float64(step.Target[1]) / float64(step.Height)}}}}}
	resp, data = a.json("POST", "/api/v1/challenges/"+chID+"/verify", map[string]any{"answer": ans, "session": session}, map[string]string{"X-Verity-Session": session})
	expectStatus(t, resp, data, 200)
	vm := decode(t, data)
	if vm["status"] != "verified" || !strings.HasPrefix(vm["token"].(string), "vfy_") {
		t.Fatalf("verify = %s", data)
	}
	// Wrong shape is rejected cleanly on a fresh challenge.
	resp, data = a.json("POST", "/api/v1/challenges", payload, headers)
	expectStatus(t, resp, data, 200)
	m2 := decode(t, data)
	ch2 := m2["challenge"].(map[string]any)
	session2 := m2["session"].(string)
	resp, data = a.json("POST", "/api/v1/challenges/"+ch2["id"].(string)+"/verify", map[string]any{"answer": map[string]any{"steps": []any{map[string]any{"points": [][]float64{{0.01, 0.01}}}}}, "session": session2}, map[string]string{"X-Verity-Session": session2})
	if resp.StatusCode != http.StatusOK || decode(t, data)["status"] != "failed" {
		t.Fatalf("wrong point status=%d body=%s", resp.StatusCode, data)
	}
}

func cognitiveSecretSteps(t *testing.T, a *apiTest, challengeID string) []map[string]any {
	t.Helper()
	ch, err := a.store.GetChallenge(context.Background(), challengeID)
	if err != nil {
		t.Fatal(err)
	}
	var sec struct {
		Steps []map[string]any `json:"steps"`
	}
	if err := json.Unmarshal(ch.Payload, &sec); err != nil || len(sec.Steps) == 0 {
		t.Fatalf("secret = %s, err=%v", ch.Payload, err)
	}
	return sec.Steps
}

func TestCognitiveOrderCountChoiceRoundTrip(t *testing.T) {
	a := newAPITestWithProviders(t, func(c *config.Config) { c.Env = "development" }, cognitive.New())
	csrf := a.login()
	for _, fam := range []string{"click_order", "dot_count", "block_fit", "slider_fit", "sequence_recall"} {
		t.Run(fam, func(t *testing.T) {
			site := a.createSite(csrf, "cognitive-"+fam, map[string]any{
				"challenge": map[string]any{
					"force_challenge": "cognitive",
					"cognitive":       map[string]any{"families": []string{fam}, "chain": 1, "max_attempts": 3},
				},
			})
			payload := chromePayload(site.PublicKey)
			payload["action"] = "signup"
			resp, data := a.json("POST", "/api/v1/challenges", payload, chromeHeaders("https://app.example.com"))
			expectStatus(t, resp, data, 200)
			m := decode(t, data)
			if m["status"] != "challenge" {
				t.Fatalf("status = %s", data)
			}
			ch := m["challenge"].(map[string]any)
			if ch["type"] != "cognitive" {
				t.Fatalf("type = %v", ch["type"])
			}
			pubPayload, _ := json.Marshal(ch["payload"])
			var pm struct {
				Steps []map[string]json.RawMessage `json:"steps"`
			}
			if err := json.Unmarshal(pubPayload, &pm); err != nil || len(pm.Steps) != 1 {
				t.Fatalf("public payload structure: %s", pubPayload)
			}
			for key := range pm.Steps[0] {
				switch key {
				case "family", "kind", "prompt", "image", "reference", "piece", "piece_width", "piece_height", "width", "height", "options", "grid_rows", "grid_cols", "sequence_length", "duration_ms":
				default:
					t.Fatalf("public payload has unexpected key %q", key)
				}
			}
			steps := cognitiveSecretSteps(t, a, ch["id"].(string))
			st := steps[0]
			var stepAnswer map[string]any
			switch fam {
			case "click_order":
				targets, ok := st["targets"].([]any)
				if !ok || len(targets) < 3 {
					t.Fatalf("bad targets: %v", st["targets"])
				}
				pts := make([][]float64, 0, len(targets))
				w, h := float64(st["width"].(float64)), float64(st["height"].(float64))
				for _, raw := range targets {
					pair := raw.([]any)
					pts = append(pts, []float64{pair[0].(float64) / w, pair[1].(float64) / h})
				}
				stepAnswer = map[string]any{"points": pts}
			case "dot_count":
				stepAnswer = map[string]any{"count": st["count"]}
			case "block_fit":
				stepAnswer = map[string]any{"choice": st["choice"]}
			case "slider_fit":
				target, ok := st["target"].([]any)
				if !ok || len(target) != 2 {
					t.Fatalf("bad slider target: %v", st["target"])
				}
				stepAnswer = map[string]any{"x": target[0].(float64) / st["width"].(float64)}
			case "sequence_recall":
				seq, ok := st["sequence"].([]any)
				if !ok || len(seq) < 3 {
					t.Fatalf("bad sequence: %v", st["sequence"])
				}
				stepAnswer = map[string]any{"sequence": seq}
			}
			session := m["session"].(string)
			resp, data = a.json("POST", "/api/v1/challenges/"+ch["id"].(string)+"/verify", map[string]any{"answer": map[string]any{"steps": []any{stepAnswer}}, "session": session}, map[string]string{"X-Verity-Session": session})
			expectStatus(t, resp, data, 200)
			if vm := decode(t, data); vm["status"] != "verified" || !strings.HasPrefix(vm["token"].(string), "vfy_") {
				t.Fatalf("verify %s = %s", fam, data)
			}
		})
	}
}

func TestCognitiveCrossChallengeAnswerSwapRejected(t *testing.T) {
	a := newAPITestWithProviders(t, func(c *config.Config) { c.Env = "development" }, cognitive.New())
	csrf := a.login()
	site := a.createSite(csrf, "cognitive-swap", map[string]any{
		"challenge": map[string]any{
			"force_challenge": "cognitive",
			"cognitive":       map[string]any{"families": []string{"dot_count"}, "chain": 1, "max_attempts": 3},
		},
	})
	payload := chromePayload(site.PublicKey)
	payload["action"] = "signup"
	create := func() (string, string, map[string]any) {
		resp, data := a.json("POST", "/api/v1/challenges", payload, chromeHeaders("https://app.example.com"))
		expectStatus(t, resp, data, 200)
		m := decode(t, data)
		ch := m["challenge"].(map[string]any)
		return ch["id"].(string), m["session"].(string), cognitiveSecretSteps(t, a, ch["id"].(string))[0]
	}
	id1, _, st1 := create()
	_, sess2, st2 := create()
	// Find two challenges with different counts so the answer is unambiguously wrong.
	tries := 0
	for fmt.Sprint(st1["count"]) == fmt.Sprint(st2["count"]) && tries < 20 {
		_, sess2, st2 = create()
		tries++
	}
	if fmt.Sprint(st1["count"]) == fmt.Sprint(st2["count"]) {
		t.Skip("could not generate two different dot counts")
	}
	resp, data := a.json("POST", "/api/v1/challenges/"+id1+"/verify", map[string]any{"answer": map[string]any{"steps": []any{map[string]any{"count": st2["count"]}}}, "session": sess2}, map[string]string{"X-Verity-Session": sess2})
	// id1 belongs to the first session; use a fresh challenge with same count answer instead if session mismatch fires.
	if resp.StatusCode == http.StatusForbidden {
		id3, sess3, st3 := create()
		resp, data = a.json("POST", "/api/v1/challenges/"+id3+"/verify", map[string]any{"answer": map[string]any{"steps": []any{map[string]any{"count": st2["count"]}}}, "session": sess3}, map[string]string{"X-Verity-Session": sess3})
		_ = st3
		if resp.StatusCode != http.StatusOK || decode(t, data)["status"] != "failed" {
			// Counts may coincide after regeneration; accept only if it did not verify.
			if decode(t, data)["status"] == "verified" && fmt.Sprint(st3["count"]) != fmt.Sprint(st2["count"]) {
				t.Fatalf("cross-challenge answer accepted: %s", data)
			}
		}
	} else if resp.StatusCode != http.StatusOK || decode(t, data)["status"] == "verified" {
		t.Fatalf("swap attempt status=%d body=%s", resp.StatusCode, data)
	}
}

func TestCognitiveAudioAlternativeIssued(t *testing.T) {
	a := newAPITestWithProviders(t, func(c *config.Config) { c.Env = "development" }, cognitive.New())
	csrf := a.login()
	site := a.createSite(csrf, "cognitive-audio-alt", map[string]any{
		"challenge": map[string]any{
			"force_challenge":   "cognitive",
			"interactive_order": []string{"cognitive"},
			"strong_order":      []string{"cognitive"},
			"audio_alternative": true,
		},
	})
	payload := chromePayload(site.PublicKey)
	payload["action"] = "signup"
	payload["preferred_type"] = "audio"
	resp, data := a.json("POST", "/api/v1/challenges", payload, chromeHeaders("https://app.example.com"))
	expectStatus(t, resp, data, 200)
	m := decode(t, data)
	ch, ok := m["challenge"].(map[string]any)
	if !ok || ch["type"] != "audio" {
		t.Fatalf("audio alternative challenge = %s", data)
	}
}
