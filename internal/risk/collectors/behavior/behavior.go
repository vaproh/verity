// Package behavior collects risk signals from recent abuse counters.
package behavior

import (
	"math"

	"github.com/vaproh/verity/internal/domain"
)

// ChallengeCounts is the Value reported by behavior.challenge_rate.
type ChallengeCounts struct {
	SessionChallenges10m int `json:"session_challenges_10m"`
	IPChallenges10m      int `json:"ip_challenges_10m"`
}

type candidate struct {
	disposition string
	points      int
	conf        float64
	explanation string
}

func (c candidate) effective() int {
	return int(math.Round(float64(c.points) * c.conf))
}

func dispositionRank(d string) int {
	switch d {
	case domain.DispositionConfirmedAbuse:
		return 3
	case domain.DispositionSuspicious:
		return 2
	case domain.DispositionUnknown:
		return 1
	}
	return 0
}

func pick(a, b candidate) candidate {
	ea, eb := a.effective(), b.effective()
	if eb > ea {
		return b
	}
	if eb == ea && dispositionRank(b.disposition) > dispositionRank(a.disposition) {
		return b
	}
	return a
}

func sig(name string, value any, c candidate) domain.Signal {
	if c.points == 0 {
		return domain.Signal{
			Name:        name,
			Category:    domain.CategoryBehavior,
			Value:       value,
			Confidence:  0.5,
			Available:   true,
			Explanation: c.explanation,
			Disposition: domain.DispositionNormal,
			Points:      0,
		}
	}
	return domain.Signal{
		Name:        name,
		Category:    domain.CategoryBehavior,
		Value:       value,
		Confidence:  c.conf,
		Available:   true,
		Explanation: c.explanation,
		Disposition: c.disposition,
		Points:      c.points,
	}
}

// Collect returns the behavior risk signals for in. All signals are always
// available; zero counters are meaningful normal observations.
func Collect(in *domain.RiskInput) []domain.Signal {
	var b domain.BehaviorFacts
	if in != nil {
		b = in.Behavior
	}
	out := make([]domain.Signal, 0, 7)

	// behavior.challenge_rate: pick the worse of the session and IP rules.
	sessionCand := candidate{domain.DispositionNormal, 0, 0.5, "session challenge rate is normal"}
	switch {
	case b.SessionChallenges10m >= 20:
		sessionCand = candidate{domain.DispositionConfirmedAbuse, 40, 0.85, "very high session challenge rate"}
	case b.SessionChallenges10m >= 8:
		sessionCand = candidate{domain.DispositionSuspicious, 22, 0.75, "elevated session challenge rate"}
	case b.SessionChallenges10m >= 4:
		sessionCand = candidate{domain.DispositionUnknown, 8, 0.6, "moderately elevated session challenge rate"}
	}
	ipCand := candidate{domain.DispositionNormal, 0, 0.5, "IP challenge rate is normal"}
	switch {
	case b.IPChallenges10m >= 60:
		ipCand = candidate{domain.DispositionConfirmedAbuse, 45, 0.85, "very high IP challenge rate"}
	case b.IPChallenges10m >= 25:
		ipCand = candidate{domain.DispositionSuspicious, 20, 0.7, "elevated IP challenge rate"}
	}
	chosen := pick(sessionCand, ipCand)
	if chosen.points == 0 {
		chosen.explanation = "session and IP challenge rates are normal"
	}
	out = append(out, sig("behavior.challenge_rate", ChallengeCounts{SessionChallenges10m: b.SessionChallenges10m, IPChallenges10m: b.IPChallenges10m}, chosen))

	// behavior.request_rate
	reqCand := candidate{domain.DispositionNormal, 0, 0.5, "IP request rate is normal"}
	switch {
	case b.IPRequests1m >= 20:
		reqCand = candidate{domain.DispositionConfirmedAbuse, 35, 0.85, "very high IP request rate"}
	case b.IPRequests1m >= 10:
		reqCand = candidate{domain.DispositionSuspicious, 18, 0.7, "elevated IP request rate"}
	}
	out = append(out, sig("behavior.request_rate", b.IPRequests1m, reqCand))

	// behavior.failure_rate
	failCand := candidate{domain.DispositionNormal, 0, 0.5, "session failure rate is normal"}
	switch {
	case b.SessionFailures10m >= 7:
		failCand = candidate{domain.DispositionConfirmedAbuse, 40, 0.8, "very high session verification failure rate"}
	case b.SessionFailures10m >= 3:
		failCand = candidate{domain.DispositionSuspicious, 20, 0.75, "elevated session verification failure rate"}
	}
	out = append(out, sig("behavior.failure_rate", b.SessionFailures10m, failCand))

	// behavior.token_reuse
	reuseCand := candidate{domain.DispositionNormal, 0, 0.5, "no verification token reuse observed"}
	switch {
	case b.TokenReuse10m >= 3:
		reuseCand = candidate{domain.DispositionConfirmedAbuse, 90, 0.95, "repeated verification token reuse attempts"}
	case b.TokenReuse10m >= 1:
		reuseCand = candidate{domain.DispositionConfirmedAbuse, 85, 0.9, "verification token reuse attempt recorded"}
	}
	out = append(out, sig("behavior.token_reuse", b.TokenReuse10m, reuseCand))

	// behavior.fast_completion
	fastCand := candidate{domain.DispositionNormal, 0, 0.5, "no implausibly fast challenge completions"}
	switch {
	case b.FastCompletions10m >= 3:
		fastCand = candidate{domain.DispositionSuspicious, 20, 0.7, "repeated implausibly fast challenge completions"}
	case b.FastCompletions10m >= 1:
		fastCand = candidate{domain.DispositionSuspicious, 10, 0.6, "implausibly fast challenge completion"}
	}
	out = append(out, sig("behavior.fast_completion", b.FastCompletions10m, fastCand))

	// behavior.session_mismatch
	mmCand := candidate{domain.DispositionNormal, 0, 0.5, "no session mismatch attempts"}
	switch {
	case b.SessionMismatch10m >= 3:
		mmCand = candidate{domain.DispositionConfirmedAbuse, 45, 0.85, "repeated verification attempts with foreign or missing session"}
	case b.SessionMismatch10m >= 1:
		mmCand = candidate{domain.DispositionSuspicious, 25, 0.8, "verification attempt with foreign or missing session"}
	}
	out = append(out, sig("behavior.session_mismatch", b.SessionMismatch10m, mmCand))

	// behavior.endpoint_abuse
	abuseCand := candidate{domain.DispositionNormal, 0, 0.5, "no endpoint abuse observed"}
	switch {
	case b.EndpointAbuse10m >= 15:
		abuseCand = candidate{domain.DispositionConfirmedAbuse, 40, 0.85, "repeated verification attempts against unknown challenges"}
	case b.EndpointAbuse10m >= 5:
		abuseCand = candidate{domain.DispositionSuspicious, 20, 0.75, "elevated verification attempts against unknown challenges"}
	}
	out = append(out, sig("behavior.endpoint_abuse", b.EndpointAbuse10m, abuseCand))

	return out
}
