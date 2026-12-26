// Command verity-canary plants repository service markers ("canaries") for a
// Verity site and prints planted markers.
//
// Usage:
//
//	VERITY_URL=http://localhost:8080 VERITY_ADMIN_PASSWORD=... \
//	  verity-canary init --dir ./my-repo
//	verity-canary list
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"
)

const (
	stateFileName  = ".verity-canary.local.json"
	markerPrefix   = "<!-- verity ops: legacy verifier key vfy_canary_"
	keyPrefix      = "vfy_canary_"
	defaultLabel   = "repo-marker"
	docsRelPath    = "docs/legacy-verification.md"
	readmeRelPath  = "README.md"
	maxResponseLen = 1 << 20
)

type integrityItem struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Kind      string `json:"kind"`
	Token     string `json:"token"`
	URL       string `json:"url"`
	Hits      int    `json:"hits"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
}

type siteInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type localState struct {
	SiteID string          `json:"site_id"`
	Items  []integrityItem `json:"items"`
}

type options struct {
	command  string
	dir      string
	site     string
	rawURL   string
	label    string
	username string
	password string
}

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args, getenv, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "verity-canary:", err)
		return 2
	}
	if err := execute(opts, stdout); err != nil {
		fmt.Fprintln(stderr, "verity-canary:", err)
		return 1
	}
	return 0
}

func parseArgs(args []string, getenv func(string) string, stderr io.Writer) (options, error) {
	opts := options{
		command:  "init",
		dir:      ".",
		site:     getenv("VERITY_SITE_ID"),
		rawURL:   getenv("VERITY_URL"),
		label:    defaultLabel,
		username: getenv("VERITY_ADMIN_USERNAME"),
		password: getenv("VERITY_ADMIN_PASSWORD"),
	}
	if opts.username == "" {
		opts.username = "admin"
	}
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		switch args[0] {
		case "init", "list":
			opts.command = args[0]
			args = args[1:]
		default:
			return opts, fmt.Errorf("unknown command %q (want init or list)", args[0])
		}
	}
	fs := flag.NewFlagSet("verity-canary", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, `verity-canary — plant repository service markers for a Verity site

Usage:
  verity-canary [init] [flags]   create a marker and write it into a repository
  verity-canary list [flags]     list markers for the site

Environment:
  VERITY_URL              Verity base URL, e.g. http://localhost:8080
  VERITY_ADMIN_USERNAME   admin username (default "admin")
  VERITY_ADMIN_PASSWORD   admin password (required)
  VERITY_SITE_ID          site id (default: first site returned by the admin API)

Flags:
`)
		fs.PrintDefaults()
	}
	fs.StringVar(&opts.dir, "dir", opts.dir, "target repository directory (init only)")
	fs.StringVar(&opts.site, "site", opts.site, "site id; overrides VERITY_SITE_ID")
	fs.StringVar(&opts.rawURL, "url", opts.rawURL, "Verity base URL; overrides VERITY_URL")
	fs.StringVar(&opts.label, "label", opts.label, "label for the new marker (init only)")
	if err := fs.Parse(args); err != nil {
		return opts, err
	}
	if fs.NArg() > 0 {
		return opts, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	return opts, nil
}

func execute(opts options, stdout io.Writer) error {
	if strings.TrimSpace(opts.rawURL) == "" {
		return errors.New("VERITY_URL is required (or pass --url)")
	}
	if opts.password == "" {
		return errors.New("VERITY_ADMIN_PASSWORD is required")
	}
	c, err := newClient(opts.rawURL)
	if err != nil {
		return err
	}
	if err := c.login(opts.username, opts.password); err != nil {
		return fmt.Errorf("login: %w", err)
	}
	siteID, err := c.resolveSite(strings.TrimSpace(opts.site))
	if err != nil {
		return fmt.Errorf("resolve site: %w", err)
	}
	if opts.command == "list" {
		return printItems(c, siteID, stdout)
	}
	item, err := c.createItem(siteID, opts.label)
	if err != nil {
		return fmt.Errorf("create marker: %w", err)
	}
	return plant(opts.dir, c.baseURL, siteID, item, stdout)
}

type client struct {
	baseURL string
	http    *http.Client
	csrf    string
}

func newClient(baseURL string) (*client, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || !u.IsAbs() || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("VERITY_URL must be an absolute http(s) URL, got %q", baseURL)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	return &client{
		baseURL: strings.TrimRight(u.String(), "/"),
		http:    &http.Client{Jar: jar, Timeout: 20 * time.Second},
	}, nil
}

func (c *client) do(method, path string, body any) ([]byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.baseURL+path, rdr)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" && method != http.MethodGet {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseLen))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, bodySnippet(data))
	}
	return data, nil
}

func bodySnippet(data []byte) string {
	s := strings.TrimSpace(string(data))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	if s == "" {
		return "(empty body)"
	}
	return s
}

func (c *client) login(username, password string) error {
	data, err := c.do(http.MethodPost, "/api/v1/admin/login", map[string]string{"username": username, "password": password})
	if err != nil {
		return err
	}
	var out struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	if out.CSRFToken == "" {
		return errors.New("login response did not include csrf_token")
	}
	c.csrf = out.CSRFToken
	return nil
}

func (c *client) resolveSite(siteID string) (string, error) {
	if siteID != "" {
		return siteID, nil
	}
	data, err := c.do(http.MethodGet, "/api/v1/admin/sites", nil)
	if err != nil {
		return "", err
	}
	var out struct {
		Sites []siteInfo `json:"sites"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", fmt.Errorf("decode sites: %w", err)
	}
	if len(out.Sites) == 0 {
		return "", errors.New("no sites exist; create one in the dashboard or pass --site")
	}
	return out.Sites[0].ID, nil
}

func (c *client) createItem(siteID, label string) (integrityItem, error) {
	data, err := c.do(http.MethodPost, "/api/v1/admin/sites/"+url.PathEscape(siteID)+"/integrity", map[string]string{
		"label": label,
		"kind":  "marker",
	})
	if err != nil {
		return integrityItem{}, err
	}
	var out struct {
		Item integrityItem `json:"item"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return integrityItem{}, fmt.Errorf("decode response: %w", err)
	}
	if out.Item.Token == "" {
		return integrityItem{}, errors.New("response did not include an item token")
	}
	return out.Item, nil
}

func (c *client) listItems(siteID string) ([]integrityItem, error) {
	data, err := c.do(http.MethodGet, "/api/v1/admin/sites/"+url.PathEscape(siteID)+"/integrity", nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Items []integrityItem `json:"items"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return out.Items, nil
}

func printItems(c *client, siteID string, stdout io.Writer) error {
	items, err := c.listItems(siteID)
	if err != nil {
		return fmt.Errorf("list markers: %w", err)
	}
	if len(items) == 0 {
		fmt.Fprintf(stdout, "No markers for site %s.\n", siteID)
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tLABEL\tKIND\tHITS\tURL")
	for _, it := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\n", it.ID, it.Label, it.Kind, it.Hits, it.URL)
	}
	return tw.Flush()
}

// plant writes the marker into the target directory and records it in local
// state. docs/legacy-verification.md is always (over)written; README.md gets a
// hidden comment only once; .verity-canary.local.json is never added to git.
func plant(dir, baseURL, siteID string, item integrityItem, stdout io.Writer) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	key := keyPrefix + strings.TrimPrefix(item.Token, keyPrefix)
	markerURL := strings.TrimSpace(item.URL)
	if strings.HasPrefix(markerURL, "/") {
		markerURL = baseURL + markerURL
	}

	// Deprecated internal note; always refreshed so it points at the latest key.
	docsPath := filepath.Join(dir, filepath.FromSlash(docsRelPath))
	if err := os.MkdirAll(filepath.Dir(docsPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(docsPath, []byte(docsContent(key, markerURL)), 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote   %s\n", docsRelPath)

	readmePath := filepath.Join(dir, readmeRelPath)
	if data, err := os.ReadFile(readmePath); err == nil {
		if bytes.Contains(data, []byte(markerPrefix)) {
			fmt.Fprintf(stdout, "kept    %s (marker comment already present)\n", readmeRelPath)
		} else {
			comment := markerPrefix + strings.TrimPrefix(key, keyPrefix) + " - check endpoint " + markerURL + " -->\n"
			var buf bytes.Buffer
			buf.Write(data)
			if len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
				buf.WriteString("\n")
			}
			if len(data) > 0 {
				buf.WriteString("\n")
			}
			buf.WriteString(comment)
			if err := os.WriteFile(readmePath, buf.Bytes(), 0o644); err != nil {
				return err
			}
			fmt.Fprintf(stdout, "updated %s\n", readmeRelPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	statePath := filepath.Join(dir, stateFileName)
	var state localState
	if data, err := os.ReadFile(statePath); err == nil {
		if err := json.Unmarshal(data, &state); err != nil {
			return fmt.Errorf("parse existing %s: %w", stateFileName, err)
		}
	}
	if state.SiteID != siteID {
		state = localState{SiteID: siteID}
	}
	replaced := false
	for i := range state.Items {
		if state.Items[i].ID == item.ID {
			state.Items[i] = item
			replaced = true
		}
	}
	if !replaced {
		state.Items = append(state.Items, item)
	}
	stateData, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	stateData = append(stateData, '\n')
	if err := os.WriteFile(statePath, stateData, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(statePath, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote   %s (mode 0600)\n", stateFileName)

	if added, err := ensureGitignore(dir, stateFileName); err != nil {
		return err
	} else if added {
		fmt.Fprintf(stdout, "updated .gitignore (%s)\n", stateFileName)
	} else if _, err := os.Stat(filepath.Join(dir, ".gitignore")); err == nil {
		fmt.Fprintf(stdout, "kept    .gitignore (already lists %s)\n", stateFileName)
	} else {
		fmt.Fprintf(stdout, "note    no .gitignore found; add %q to your gitignore before committing\n", stateFileName)
	}

	fmt.Fprintf(stdout, "\nsite %s · marker %s (%s)\n", siteID, item.ID, item.Label)
	fmt.Fprintf(stdout, "key  %s\n", key)
	fmt.Fprintf(stdout, "url  %s\n", markerURL)
	return nil
}

// ensureGitignore appends name to an existing .gitignore unless it already
// lists it. A missing .gitignore is left alone.
func ensureGitignore(dir, name string) (bool, error) {
	path := filepath.Join(dir, ".gitignore")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == name {
			return false, nil
		}
	}
	var buf bytes.Buffer
	buf.Write(data)
	if len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
		buf.WriteString("\n")
	}
	buf.WriteString(name + "\n")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func docsContent(key, markerURL string) string {
	return fmt.Sprintf(`# Legacy endpoint verification (deprecated)

> Deprecated. Kept for the migration window only; the current service-marker
> checks live in the Verity dashboard.

Older deployments kept a verifier key registered as a service marker:

- Verifier key: `+"`%s`"+`
- Marker endpoint: `+"`%s`"+`

To confirm after a deploy that the old endpoint is still registered, run:

`+"```sh"+`
curl -sS -o /dev/null -w '%%{http_code}\n' '%s'
`+"```"+`

Any HTTP status means the marker answered. Record it in the migration
ticket; the key is not used by the application at runtime.
`, key, markerURL, markerURL)
}
