package api_test

import (
	"context"
	"encoding/json"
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
