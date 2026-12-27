package main

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// policy is an ordered list of match/action rules. The first matching rule
// wins; when none matches the gate falls back to normal wall behavior.
type policy struct {
	Rules []policyRule
}

type policyRule struct {
	Match  policyMatch
	Action string
}

type policyMatch struct {
	UserAgentContains []string
	PathPrefixes      []string
	Methods           []string
	Countries         []string
	CIDRs             []*net.IPNet
	Headers           map[string]string
}

type policyFile struct {
	Rules []ruleFile `yaml:"rules"`
}

func (p *policyFile) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.DocumentNode && len(node.Content) == 1 {
		node = node.Content[0]
	}
	switch node.Kind {
	case yaml.SequenceNode:
		var rules []ruleFile
		if err := node.Decode(&rules); err != nil {
			return err
		}
		p.Rules = rules
	case yaml.MappingNode:
		type plain policyFile
		var raw plain
		if err := node.Decode(&raw); err != nil {
			return err
		}
		p.Rules = raw.Rules
	default:
		return errors.New("policy must be a mapping with rules or a list of rules")
	}
	return nil
}

type ruleFile struct {
	Action string     `yaml:"action"`
	Match  *matchFile `yaml:"match"`

	// Flat match fields are accepted as well as the nested match mapping.
	UserAgentContains stringList  `yaml:"user_agent_contains"`
	PathPrefix        stringList  `yaml:"path_prefix"`
	Method            stringList  `yaml:"method"`
	Country           stringList  `yaml:"country"`
	CIDR              stringList  `yaml:"cidr"`
	Header            headerMatch `yaml:"header"`
}

type matchFile struct {
	UserAgentContains stringList  `yaml:"user_agent_contains"`
	PathPrefix        stringList  `yaml:"path_prefix"`
	Method            stringList  `yaml:"method"`
	Country           stringList  `yaml:"country"`
	CIDR              stringList  `yaml:"cidr"`
	Header            headerMatch `yaml:"header"`
}

type stringList []string

func (s *stringList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	switch node.Kind {
	case yaml.ScalarNode:
		v := strings.TrimSpace(node.Value)
		if v == "" {
			*s = nil
		} else {
			*s = []string{v}
		}
	case yaml.SequenceNode:
		out := make([]string, 0, len(node.Content))
		for _, child := range node.Content {
			if child.Kind != yaml.ScalarNode {
				return errors.New("list entries must be strings")
			}
			v := strings.TrimSpace(child.Value)
			if v != "" {
				out = append(out, v)
			}
		}
		*s = out
	default:
		return errors.New("expected a string or list of strings")
	}
	return nil
}

type headerMatch map[string]string

func (h *headerMatch) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	switch node.Kind {
	case yaml.MappingNode:
		if len(node.Content)%2 != 0 {
			return errors.New("invalid header mapping")
		}
		out := make(map[string]string, len(node.Content)/2)
		for i := 0; i < len(node.Content); i += 2 {
			key := strings.ToLower(strings.TrimSpace(node.Content[i].Value))
			if key == "" {
				continue
			}
			valNode := node.Content[i+1]
			if valNode.Kind != yaml.ScalarNode {
				return errors.New("header match values must be strings")
			}
			out[key] = strings.TrimSpace(valNode.Value)
		}
		*h = out
	case yaml.ScalarNode:
		raw := strings.TrimSpace(node.Value)
		if raw == "" {
			*h = nil
			return nil
		}
		key, val, err := parseHeaderScalar(raw)
		if err != nil {
			return err
		}
		*h = map[string]string{key: val}
	case yaml.SequenceNode:
		out := make(map[string]string, len(node.Content))
		for _, child := range node.Content {
			if child.Kind != yaml.ScalarNode {
				return errors.New("header match entries must be strings")
			}
			raw := strings.TrimSpace(child.Value)
			if raw == "" {
				continue
			}
			key, val, err := parseHeaderScalar(raw)
			if err != nil {
				return err
			}
			out[key] = val
		}
		*h = out
	default:
		return errors.New("expected a header mapping")
	}
	return nil
}

func parseHeaderScalar(raw string) (string, string, error) {
	var name, value string
	if idx := strings.Index(raw, ":"); idx >= 0 {
		name, value = raw[:idx], raw[idx+1:]
	} else if idx := strings.Index(raw, "="); idx >= 0 {
		name, value = raw[:idx], raw[idx+1:]
	} else {
		// Bare header name means "header must be present".
		name, value = raw, "*"
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return "", "", errors.New("header match name must not be empty")
	}
	return name, strings.TrimSpace(value), nil
}

func loadPolicyFile(path string) (*policy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parsePolicy(raw)
}

func parsePolicy(raw []byte) (*policy, error) {
	var pf policyFile
	if err := yaml.Unmarshal(raw, &pf); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	out := &policy{Rules: make([]policyRule, 0, len(pf.Rules))}
	for i, rf := range pf.Rules {
		action := strings.ToLower(strings.TrimSpace(rf.Action))
		switch action {
		case "allow", "challenge", "block", "maze":
		default:
			return nil, fmt.Errorf("rule %d: action must be allow, challenge, block or maze", i+1)
		}
		m := policyMatch{
			UserAgentContains: append([]string{}, rf.UserAgentContains...),
			PathPrefixes:      append([]string{}, rf.PathPrefix...),
			Methods:           upperList(rf.Method),
			Countries:         lowerList(rf.Country),
			Headers:           map[string]string{},
		}
		var cidrRaw []string
		cidrRaw = append(cidrRaw, rf.CIDR...)
		for k, v := range rf.Header {
			m.Headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
		if rf.Match != nil {
			m.UserAgentContains = append(m.UserAgentContains, rf.Match.UserAgentContains...)
			m.PathPrefixes = append(m.PathPrefixes, rf.Match.PathPrefix...)
			m.Methods = append(m.Methods, upperList(rf.Match.Method)...)
			m.Countries = append(m.Countries, lowerList(rf.Match.Country)...)
			cidrRaw = append(cidrRaw, rf.Match.CIDR...)
			for k, v := range rf.Match.Header {
				m.Headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
		if len(m.Headers) == 0 {
			m.Headers = nil
		}
		cidrs, err := compileCIDRs(cidrRaw)
		if err != nil {
			return nil, fmt.Errorf("rule %d: cidr: %w", i+1, err)
		}
		m.CIDRs = cidrs
		out.Rules = append(out.Rules, policyRule{Match: m, Action: action})
	}
	return out, nil
}

func upperList(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		v = strings.ToUpper(strings.TrimSpace(v))
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func lowerList(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		v = strings.ToLower(strings.TrimSpace(v))
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func compileCIDRs(list []string) ([]*net.IPNet, error) {
	if len(list) == 0 {
		return nil, nil
	}
	out := make([]*net.IPNet, 0, len(list))
	for _, raw := range list {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		var n *net.IPNet
		if strings.Contains(raw, "/") {
			_, parsed, err := net.ParseCIDR(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q", raw)
			}
			n = parsed
		} else {
			ip := net.ParseIP(raw)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP/CIDR %q", raw)
			}
			if v4 := ip.To4(); v4 != nil {
				n = &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
			} else {
				n = &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
			}
		}
		out = append(out, n)
	}
	return out, nil
}

func (m policyMatch) matches(r *http.Request, trustedProxy bool) bool {
	if len(m.UserAgentContains) > 0 {
		ua := strings.ToLower(r.UserAgent())
		found := false
		for _, needle := range m.UserAgentContains {
			if strings.Contains(ua, strings.ToLower(needle)) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(m.PathPrefixes) > 0 {
		found := false
		for _, prefix := range m.PathPrefixes {
			if strings.HasPrefix(r.URL.Path, prefix) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(m.Methods) > 0 {
		found := false
		for _, method := range m.Methods {
			if method == "*" || strings.EqualFold(r.Method, method) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(m.Countries) > 0 {
		code := strings.ToLower(countryCode(r, trustedProxy))
		if code == "" {
			return false
		}
		found := false
		for _, want := range m.Countries {
			if code == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if len(m.CIDRs) > 0 {
		ip := net.ParseIP(clientIP(r, trustedProxy))
		if ip == nil {
			return false
		}
		found := false
		for _, n := range m.CIDRs {
			if n.Contains(ip) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	for name, want := range m.Headers {
		values := r.Header.Values(name)
		if want == "*" {
			if len(values) == 0 {
				return false
			}
			continue
		}
		if len(values) == 0 || values[0] != want {
			return false
		}
	}
	return true
}

// countryCode reads a geo header only when the gate is behind a trusted proxy;
// otherwise any client could spoof its country.
func countryCode(r *http.Request, trustedProxy bool) string {
	if !trustedProxy {
		return ""
	}
	for _, name := range []string{"CF-IPCountry", "X-Country-Code"} {
		if v := strings.TrimSpace(r.Header.Get(name)); v != "" {
			return strings.ToUpper(v)
		}
	}
	return ""
}
