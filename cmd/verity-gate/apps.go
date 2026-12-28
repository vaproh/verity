package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// appConfig is the raw YAML/JSON multi-app entry.
type appConfig struct {
	Host           string   `yaml:"host"`
	Upstream       string   `yaml:"upstream"`
	Profile        string   `yaml:"profile"`
	ProtectedPaths []string `yaml:"protected_paths"`
}

type appsDocument struct {
	Apps []appDocumentEntry `yaml:"apps"`
}

type appDocumentEntry struct {
	Host           string     `yaml:"host"`
	Upstream       string     `yaml:"upstream"`
	Profile        string     `yaml:"profile"`
	ProtectedPaths stringList `yaml:"protected_paths"`
}

type gateApp struct {
	Host           string
	Upstream       *url.URL
	Profile        string
	ProtectedPaths []string
}

func loadAppsFile(path string) ([]appConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseApps(raw)
}

func parseApps(raw []byte) ([]appConfig, error) {
	var doc appsDocument
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	if len(doc.Apps) == 0 {
		return nil, errors.New("apps must contain at least one entry")
	}
	out := make([]appConfig, 0, len(doc.Apps))
	for i, a := range doc.Apps {
		paths := make([]string, 0, len(a.ProtectedPaths))
		for _, p := range a.ProtectedPaths {
			p = strings.TrimSpace(p)
			if p != "" {
				paths = append(paths, p)
			}
		}
		out = append(out, appConfig{
			Host:           strings.TrimSpace(a.Host),
			Upstream:       strings.TrimSpace(a.Upstream),
			Profile:        strings.ToLower(strings.TrimSpace(a.Profile)),
			ProtectedPaths: paths,
		})
		if out[i].Profile == "" {
			out[i].Profile = "generic"
		}
	}
	if _, err := compileApps(out); err != nil {
		return nil, err
	}
	return out, nil
}

func compileApps(raw []appConfig) ([]*gateApp, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	seen := make(map[string]bool, len(raw))
	out := make([]*gateApp, 0, len(raw))
	for i, a := range raw {
		host := strings.ToLower(strings.TrimSpace(a.Host))
		if host == "" {
			return nil, fmt.Errorf("app %d: host is required", i+1)
		}
		if seen[host] {
			return nil, fmt.Errorf("app %d: duplicate host %q", i+1, a.Host)
		}
		seen[host] = true
		upstream, err := parseBaseURL("apps["+a.Host+"].upstream", a.Upstream)
		if err != nil {
			return nil, fmt.Errorf("app %d: %w", i+1, err)
		}
		profile := strings.ToLower(strings.TrimSpace(a.Profile))
		if profile == "" {
			profile = "generic"
		}
		switch profile {
		case "generic", "jellyfin", "gitea":
		default:
			return nil, fmt.Errorf("app %d: profile must be generic, jellyfin or gitea", i+1)
		}
		paths := make([]string, 0, len(a.ProtectedPaths))
		for _, p := range a.ProtectedPaths {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if !strings.HasPrefix(p, "/") {
				return nil, fmt.Errorf("app %d: protected_paths entries must start with /", i+1)
			}
			paths = append(paths, p)
		}
		out = append(out, &gateApp{
			Host:           host,
			Upstream:       upstream,
			Profile:        profile,
			ProtectedPaths: paths,
		})
	}
	return out, nil
}

func (g *gate) appForHost(host string) *gateApp {
	for _, app := range g.apps {
		if hostMatches(host, app.Host) {
			return app
		}
	}
	return nil
}

func (a *gateApp) matchesProtectedPath(path string) bool {
	lower := strings.ToLower(path)
	for _, prefix := range a.ProtectedPaths {
		if strings.HasPrefix(lower, strings.ToLower(prefix)) {
			return true
		}
	}
	return false
}

func normalizeLoginPath(path string) string {
	p := strings.ToLower(path)
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

var genericLoginPaths = []string{
	"/login",
	"/signin",
	"/auth/login",
	"/api/login",
	"/api/auth/login",
	"/session",
	"/users/login",
	"/user/login",
	"/users/authenticate",
	"/users/authenticatebyname",
	"/users/signup",
	"/signup",
	"/register",
	"/install",
	"/setup",
}

// isProtectedLogin reports whether a request targets a login, signup or
// onboarding endpoint for the configured app profile.
func isProtectedLogin(profile, method, path string) bool {
	p := normalizeLoginPath(path)
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "", "generic":
		if !strings.EqualFold(method, http.MethodPost) {
			return false
		}
		for _, want := range genericLoginPaths {
			if p == want || strings.HasSuffix(p, want) {
				return true
			}
		}
		return false
	case "jellyfin":
		if strings.HasPrefix(p, "/quickconnect/") || p == "/quickconnect" {
			switch p {
			case "/quickconnect/initiate", "/quickconnect/connect", "/quickconnect/status":
				return false
			default:
				return true
			}
		}
		switch p {
		case "/users/authenticatebyname", "/users/authenticate",
			"/users/startforgotpasswordprocess", "/users/forgotpassword",
			"/users/register":
			return true
		}
		return false
	case "gitea":
		switch p {
		case "/user/login", "/user/sign_up", "/install":
			return true
		case "/user/logout":
			return strings.EqualFold(method, http.MethodPost)
		}
		if strings.HasPrefix(p, "/api/v1/users/") {
			rest := strings.TrimPrefix(p, "/api/v1/users/")
			parts := strings.Split(rest, "/")
			if len(parts) >= 2 && parts[0] != "" && parts[1] == "tokens" {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func isJellyfinQuickConnectAuthorize(path string) bool {
	return normalizeLoginPath(path) == "/quickconnect/authorize"
}

func writeVerificationRequired(w http.ResponseWriter) {
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error": map[string]string{
			"code":    "verification_required",
			"message": "verification required",
		},
	})
}
