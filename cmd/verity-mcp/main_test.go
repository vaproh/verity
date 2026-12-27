package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestMCPInitializeListAndTools(t *testing.T) {
	var mu sync.Mutex
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer vak_test" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		calls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/admin/sites":
			_, _ = w.Write([]byte(`{"sites":[{"id":"site_1","name":"One"}]}`))
		case "/api/v1/admin/sites/site_1":
			_, _ = w.Write([]byte(`{"site":{"id":"site_1"},"traffic":{"mode":"guarded","auto":false}}`))
		case "/api/v1/admin/sites/site_1/agents/summary":
			_, _ = w.Write([]byte(`{"blocked":2,"limited":1}`))
		default:
			http.Error(w, `{"error":{"code":"not_found"}}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_sites","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"traffic_mode","arguments":{"site_id":"site_1"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_site_config","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"bogus"}`,
	}, "\n") + "\n"
	var out strings.Builder
	if err := newMCPServer(srv.URL, "vak_test", srv.Client()).serve(strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 responses (notification suppressed), got %d:\n%s", len(lines), out.String())
	}
	responses := make([]map[string]any, len(lines))
	for i, line := range lines {
		if err := json.Unmarshal([]byte(line), &responses[i]); err != nil {
			t.Fatalf("response %d invalid JSON: %v\n%s", i, err, line)
		}
	}
	initResult := responses[0]["result"].(map[string]any)
	if initResult["protocolVersion"] == "" || initResult["serverInfo"].(map[string]any)["name"] != serverName {
		t.Fatalf("unexpected initialize: %s", lines[0])
	}
	toolsList := responses[1]["result"].(map[string]any)["tools"].([]any)
	if len(toolsList) != 4 {
		t.Fatalf("expected 4 tools, got %d", len(toolsList))
	}
	names := map[string]bool{}
	for _, raw := range toolsList {
		names[raw.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{"list_sites", "get_site_config", "traffic_mode", "agents_summary"} {
		if !names[want] {
			t.Fatalf("missing tool %s: %v", want, names)
		}
	}
	toolText := func(idx int) (string, bool) {
		result := responses[idx]["result"].(map[string]any)
		content := result["content"].([]any)
		item := content[0].(map[string]any)
		isErr, _ := result["isError"].(bool)
		return item["text"].(string), isErr
	}
	text, isErr := toolText(2)
	if isErr || !strings.Contains(text, "site_1") {
		t.Fatalf("list_sites failed: isError=%v text=%s", isErr, text)
	}
	text, isErr = toolText(3)
	if isErr || !strings.Contains(text, `"guarded"`) {
		t.Fatalf("traffic_mode failed: isError=%v text=%s", isErr, text)
	}
	text, isErr = toolText(4)
	if !isErr || !strings.Contains(text, "site_id") {
		t.Fatalf("missing site_id should be a tool error: isError=%v text=%s", isErr, text)
	}
	errObj, _ := responses[5]["error"].(map[string]any)
	if errObj == nil || errObj["code"].(float64) != -32601 {
		t.Fatalf("expected -32601 for unknown method: %s", lines[5])
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 {
		t.Fatalf("expected 2 HTTP calls with bearer auth, got %d", calls)
	}
}

func TestMCPAgentsSummaryAndHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer vak_test" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/v1/admin/sites/site_1/agents/summary" {
			_, _ = w.Write([]byte(`{"blocked":2,"limited":1}`))
			return
		}
		http.Error(w, `{"error":{"code":"not_found"}}`, http.StatusNotFound)
	}))
	defer srv.Close()
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"agents_summary","arguments":{"site_id":"site_1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_site_config","arguments":{"site_id":"site_missing"}}}`,
	}, "\n") + "\n"
	var out strings.Builder
	if err := newMCPServer(srv.URL, "vak_test", srv.Client()).serve(strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 responses, got %s", out.String())
	}
	var first, second map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &first)
	_ = json.Unmarshal([]byte(lines[1]), &second)
	if first["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("agents_summary should succeed: %s", lines[0])
	}
	if !second["result"].(map[string]any)["isError"].(bool) {
		t.Fatalf("HTTP 404 should be a tool error: %s", lines[1])
	}
}

func TestMCPParseError(t *testing.T) {
	var out strings.Builder
	if err := newMCPServer("http://127.0.0.1:1", "vak_test", nil).serve(strings.NewReader("not json\n"), &out); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(strings.NewReader(out.String()))
	if !sc.Scan() || !strings.Contains(sc.Text(), "-32700") {
		t.Fatalf("expected parse error response, got %q", out.String())
	}
}
