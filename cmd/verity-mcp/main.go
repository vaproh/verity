// Command verity-mcp is a small read-only stdio MCP (Model Context Protocol)
// server for a Verity deployment. It exposes four tools backed by the scoped
// admin API over HTTP bearer authentication.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	serverName    = "verity-mcp"
	serverVersion = "1.0.0"
	maxResponse   = 1 << 20
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func siteIDSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"site_id": map[string]any{"type": "string", "description": "Verity site id (site_...)"},
		},
		"required": []string{"site_id"},
	}
}

var tools = []toolDef{
	{
		Name:        "list_sites",
		Description: "List sites visible to the configured Verity admin API key.",
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	},
	{
		Name:        "get_site_config",
		Description: "Return a site's configuration, keys, stats and traffic mode.",
		InputSchema: siteIDSchema(),
	},
	{
		Name:        "traffic_mode",
		Description: "Return the current traffic mode and auto flag for a site.",
		InputSchema: siteIDSchema(),
	},
	{
		Name:        "agents_summary",
		Description: "Return 24-hour agent outcome counts for a site.",
		InputSchema: siteIDSchema(),
	},
}

type mcpServer struct {
	baseURL string
	apiKey  string
	client  *http.Client
}

func newMCPServer(baseURL, apiKey string, client *http.Client) *mcpServer {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	return &mcpServer{baseURL: strings.TrimRight(baseURL, "/"), apiKey: apiKey, client: client}
}

func (s *mcpServer) get(path string) ([]byte, int, error) {
	req, err := http.NewRequest(http.MethodGet, s.baseURL+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+s.apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return body, resp.StatusCode, nil
}

func (s *mcpServer) tool(name string, args map[string]any) (string, bool) {
	argSite := func() (string, error) {
		v, _ := args["site_id"].(string)
		v = strings.TrimSpace(v)
		if v == "" {
			return "", errors.New("site_id is required")
		}
		if len(v) > 128 || strings.ContainsAny(v, "/\\?#") {
			return "", errors.New("invalid site_id")
		}
		return v, nil
	}
	var path string
	var extract func([]byte) (any, error)
	switch name {
	case "list_sites":
		path = "/api/v1/admin/sites"
	case "get_site_config":
		id, err := argSite()
		if err != nil {
			return err.Error(), true
		}
		path = "/api/v1/admin/sites/" + url.PathEscape(id)
	case "traffic_mode":
		id, err := argSite()
		if err != nil {
			return err.Error(), true
		}
		path = "/api/v1/admin/sites/" + url.PathEscape(id)
		extract = func(body []byte) (any, error) {
			var m map[string]any
			if err := json.Unmarshal(body, &m); err != nil {
				return nil, err
			}
			return m["traffic"], nil
		}
	case "agents_summary":
		id, err := argSite()
		if err != nil {
			return err.Error(), true
		}
		path = "/api/v1/admin/sites/" + url.PathEscape(id) + "/agents/summary"
	default:
		return "unknown tool: " + name, true
	}
	body, status, err := s.get(path)
	if err != nil {
		return err.Error(), true
	}
	if status < 200 || status >= 300 {
		msg := strings.TrimSpace(string(body))
		if msg == "" {
			msg = fmt.Sprintf("verity returned HTTP %d", status)
		}
		return msg, true
	}
	if extract != nil {
		v, err := extract(body)
		if err != nil {
			return err.Error(), true
		}
		out, err := json.Marshal(v)
		if err != nil {
			return err.Error(), true
		}
		return string(out), false
	}
	return strings.TrimSpace(string(body)), false
}

func (s *mcpServer) handle(req rpcRequest) *rpcResponse {
	if req.JSONRPC != "2.0" && req.JSONRPC != "" {
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid request"}}
	}
	if req.Method == "" {
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid request"}}
	}
	// Notifications have no id and must not receive a response.
	if len(req.ID) == 0 && strings.HasPrefix(req.Method, "notifications/") {
		return nil
	}
	switch req.Method {
	case "initialize":
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"protocolVersion": "2024-11-05",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": serverName, "version": serverVersion},
		}}
	case "ping":
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}
	case "tools/list":
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": tools}}
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		text, isErr := s.tool(params.Name, params.Arguments)
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": isErr,
		}}
	default:
		return &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}}
	}
}

func (s *mcpServer) serve(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if werr := enc.Encode(rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}}); werr != nil {
				return werr
			}
			continue
		}
		resp := s.handle(req)
		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func main() {
	baseURL := strings.TrimSpace(os.Getenv("VERITY_URL"))
	apiKey := strings.TrimSpace(os.Getenv("VERITY_ADMIN_API_KEY"))
	if baseURL == "" || apiKey == "" {
		fmt.Fprintln(os.Stderr, "verity-mcp: VERITY_URL and VERITY_ADMIN_API_KEY are required")
		os.Exit(1)
	}
	if err := newMCPServer(baseURL, apiKey, nil).serve(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "verity-mcp:", err)
		os.Exit(1)
	}
}
