// Package engine evaluates risk collectors against a policy and produces an
// explainable RiskReport.
package engine

import (
	"fmt"
	"maps"
	"math"
	"sort"
	"strings"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/risk/collectors/behavior"
	"github.com/vaproh/verity/internal/risk/collectors/browser"
	"github.com/vaproh/verity/internal/risk/collectors/headers"
	"github.com/vaproh/verity/internal/risk/collectors/network"
	"github.com/vaproh/verity/internal/risk/collectors/session"
	"github.com/vaproh/verity/internal/risk/collectors/useragent"
	"github.com/vaproh/verity/internal/risk/policies"
)

// Evaluator applies a policy to RiskInput. It is read-only and safe for
// concurrent use after construction.
type Evaluator struct {
	policy policies.Policy
}

// New builds an Evaluator from p, copying its weights map.
func New(p policies.Policy) *Evaluator {
	p.Weights = maps.Clone(p.Weights)
	return &Evaluator{policy: p}
}

// Evaluate runs every enabled collector and returns the explainable report.
// It never mutates in.
func (e *Evaluator) Evaluate(in *domain.RiskInput) domain.RiskReport {
	src := in
	if src == nil {
		src = &domain.RiskInput{}
	}

	var collected []domain.Signal
	c := e.policy.Collectors
	if c.UserAgent {
		collected = append(collected, useragent.Collect(src)...)
	}
	if c.Headers {
		collected = append(collected, headers.Collect(src)...)
	}
	if c.Browser {
		collected = append(collected, browser.Collect(src)...)
	}
	if c.Session {
		collected = append(collected, session.Collect(src)...)
	}
	if c.Behavior {
		collected = append(collected, behavior.Collect(src)...)
	}
	if c.Network {
		collected = append(collected, network.Collect(src)...)
	}

	signals := make([]domain.Signal, 0, len(collected))
	total := e.policy.Baseline
	for _, s := range collected {
		if !s.Available {
			s.Points = 0
			signals = append(signals, s)
			continue
		}
		weight := 1.0
		if w, ok := e.policy.Weights[s.Name]; ok {
			weight = w
		}
		effective := int(math.Round(float64(s.Points) * s.Confidence * weight))
		s.Points = effective
		total += effective
		signals = append(signals, s)
	}

	if total < e.policy.MinScore {
		total = e.policy.MinScore
	}
	if total > e.policy.MaxScore {
		total = e.policy.MaxScore
	}

	band, action := e.bandAction(total)
	return domain.RiskReport{
		Score:   total,
		Band:    band,
		Action:  action,
		Signals: signals,
		Summary: summarize(total, band, signals),
	}
}

func (e *Evaluator) bandAction(score int) (string, string) {
	th := e.policy.Thresholds
	switch {
	case score < th.PassiveApprove:
		return domain.BandPassive, domain.ActionAllow
	case score < th.Monitor:
		return domain.BandMonitor, domain.ActionMonitor
	case score < th.Challenge:
		return domain.BandChallenge, domain.ActionChallenge
	case score < th.Strong:
		return domain.BandStrong, domain.ActionStrongChallenge
	default:
		return domain.BandBlock, domain.ActionBlock
	}
}

type contributor struct {
	name   string
	points int
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func summarize(score int, band string, signals []domain.Signal) string {
	contribs := make([]contributor, 0, len(signals))
	for _, s := range signals {
		if s.Available && s.Points != 0 {
			contribs = append(contribs, contributor{name: s.Name, points: s.Points})
		}
	}
	if len(contribs) == 0 {
		return fmt.Sprintf("score %d (%s): no risk signals", score, band)
	}
	sort.SliceStable(contribs, func(i, j int) bool {
		return absInt(contribs[i].points) > absInt(contribs[j].points)
	})
	if len(contribs) > 4 {
		contribs = contribs[:4]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "score %d (%s): ", score, band)
	for i, c := range contribs {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %+d", c.name, c.points)
	}
	return b.String()
}
