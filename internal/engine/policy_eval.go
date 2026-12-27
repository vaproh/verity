package engine

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/geoip"
	"github.com/vaproh/verity/internal/netrep"
	"github.com/vaproh/verity/internal/policy"
)

// policyActive reports whether a site has configured the v3 rules engine.
func policyActive(p domain.PolicyConfig) bool {
	if p.Version != 0 || len(p.Rules) > 0 {
		return true
	}
	return p.DefaultAction != "" && p.DefaultAction != "allow"
}

func (e *Engine) evaluateSitePolicy(ctx context.Context, siteID string, cfg *domain.SiteConfig, req CreateRequest, hostname, action string, report domain.RiskReport, clientState string, now time.Time) (*policy.Decision, error) {
	if !policyActive(cfg.Policies) {
		return nil, nil
	}
	ag := e.evaluateAgentPolicy(cfg, req.HTTP.UserAgent, req.HTTP.IP)
	class := ag.Class
	if class == "" {
		class = "human"
	}
	trust := "new"
	if clientState == "verified" {
		trust = "verified"
	} else if clientState == "trusted" {
		trust = "trusted"
	}
	network := "residential"
	if _, hosting := netrep.Hosting(req.HTTP.IP); hosting {
		network = "datacenter"
	} else if _, proxy := netrep.Proxy(req.HTTP.IP); proxy {
		network = "proxy"
	}
	headers := map[string]string{}
	for k, vals := range req.HTTP.Header {
		if len(vals) > 0 {
			headers[strings.ToLower(k)] = vals[0]
		}
	}
	p := cfg.Policies.ToPolicy()
	pr := policy.Request{
		SiteID: siteID, Action: action, Hostname: hostname, Path: "/api/v1/challenges",
		Method: http.MethodPost, UserAgent: req.HTTP.UserAgent, Origin: req.HTTP.Origin,
		Language: headers["accept-language"], Browser: deviceHint(req.Fingerprint, "browser"),
		OS: deviceHint(req.Fingerprint, "os"), Device: deviceHint(req.Fingerprint, "device"),
		IP: req.HTTP.IP, Network: network, TrustState: trust, AgentClass: class,
		Country: geoCountry(e.geo, req.HTTP.IP), ASN: geoASN(e.geo, req.HTTP.IP),
		AgentVerified: ag.Verified, Risk: report.Score, VisitorID: req.ClientID,
		Headers: headers, Now: now,
	}
	d := policy.Evaluate(pr, p)
	return &d, nil
}

func deviceHint(fp map[string]any, key string) string {
	if fp == nil {
		return ""
	}
	if v, ok := fp[key].(string); ok {
		return v
	}
	if v, ok := fp["platform"].(string); ok && key == "os" {
		return v
	}
	return ""
}

func policyAuditLevel(action string) string {
	switch action {
	case "block", "maze":
		return "warn"
	case "challenge", "harder", "limited":
		return "info"
	default:
		return "info"
	}
}

func geoCountry(db *geoip.DB, ip string) string {
	c, _ := db.Lookup(ip)
	return c
}

func geoASN(db *geoip.DB, ip string) string {
	_, a := db.Lookup(ip)
	return a
}
