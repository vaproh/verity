package behavior_test

import (
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/risk/collectors/behavior"
)

func byName(signals []domain.Signal) map[string]domain.Signal {
	m := make(map[string]domain.Signal, len(signals))
	for _, s := range signals {
		m[s.Name] = s
	}
	return m
}

func TestCollectNilAllNormalAvailable(t *testing.T) {
	counts := []int{0, -1, -100}
	for _, c := range counts {
		in := &domain.RiskInput{Behavior: domain.BehaviorFacts{
			SessionChallenges10m: c, IPChallenges10m: c, IPRequests1m: c, SessionFailures10m: c,
			TokenReuse10m: c, FastCompletions10m: c, SessionMismatch10m: c, EndpointAbuse10m: c,
		}}
		for _, input := range []*domain.RiskInput{nil, in} {
			signals := behavior.Collect(input)
			if len(signals) != 7 {
				t.Fatalf("got %d signals, want 7", len(signals))
			}
			for _, s := range signals {
				if !s.Available || s.Points != 0 || s.Disposition != domain.DispositionNormal || s.Category != domain.CategoryBehavior {
					t.Fatalf("zero counts %s = %+v, want available normal 0", s.Name, s)
				}
			}
		}
	}
}

func check(t *testing.T, name string, in domain.BehaviorFacts, wantPoints int, wantConf float64, wantDisp string) {
	t.Helper()
	m := byName(behavior.Collect(&domain.RiskInput{Behavior: in}))
	s := m[name]
	if !s.Available || s.Points != wantPoints || s.Disposition != wantDisp {
		t.Fatalf("%s with %+v = %+v, want points=%d disp=%s", name, in, s, wantPoints, wantDisp)
	}
	if wantPoints != 0 && s.Confidence != wantConf {
		t.Fatalf("%s confidence = %v, want %v", name, s.Confidence, wantConf)
	}
}

func TestBehaviorThresholds(t *testing.T) {
	// challenge_rate: session rules
	check(t, "behavior.challenge_rate", domain.BehaviorFacts{SessionChallenges10m: 4}, 8, 0.6, domain.DispositionUnknown)
	check(t, "behavior.challenge_rate", domain.BehaviorFacts{SessionChallenges10m: 8}, 22, 0.75, domain.DispositionSuspicious)
	check(t, "behavior.challenge_rate", domain.BehaviorFacts{SessionChallenges10m: 20}, 40, 0.85, domain.DispositionConfirmedAbuse)
	// IP rules and worse-wins selection
	check(t, "behavior.challenge_rate", domain.BehaviorFacts{IPChallenges10m: 25}, 20, 0.7, domain.DispositionSuspicious)
	check(t, "behavior.challenge_rate", domain.BehaviorFacts{IPChallenges10m: 60}, 45, 0.85, domain.DispositionConfirmedAbuse)
	check(t, "behavior.challenge_rate", domain.BehaviorFacts{SessionChallenges10m: 4, IPChallenges10m: 25}, 20, 0.7, domain.DispositionSuspicious)
	check(t, "behavior.challenge_rate", domain.BehaviorFacts{SessionChallenges10m: 20, IPChallenges10m: 25}, 40, 0.85, domain.DispositionConfirmedAbuse)
	check(t, "behavior.challenge_rate", domain.BehaviorFacts{SessionChallenges10m: 4, IPChallenges10m: 60}, 45, 0.85, domain.DispositionConfirmedAbuse)

	check(t, "behavior.request_rate", domain.BehaviorFacts{IPRequests1m: 10}, 18, 0.7, domain.DispositionSuspicious)
	check(t, "behavior.request_rate", domain.BehaviorFacts{IPRequests1m: 20}, 35, 0.85, domain.DispositionConfirmedAbuse)

	check(t, "behavior.failure_rate", domain.BehaviorFacts{SessionFailures10m: 3}, 20, 0.75, domain.DispositionSuspicious)
	check(t, "behavior.failure_rate", domain.BehaviorFacts{SessionFailures10m: 7}, 40, 0.8, domain.DispositionConfirmedAbuse)

	check(t, "behavior.token_reuse", domain.BehaviorFacts{TokenReuse10m: 1}, 85, 0.9, domain.DispositionConfirmedAbuse)
	check(t, "behavior.token_reuse", domain.BehaviorFacts{TokenReuse10m: 3}, 90, 0.95, domain.DispositionConfirmedAbuse)

	check(t, "behavior.fast_completion", domain.BehaviorFacts{FastCompletions10m: 1}, 10, 0.6, domain.DispositionSuspicious)
	check(t, "behavior.fast_completion", domain.BehaviorFacts{FastCompletions10m: 3}, 20, 0.7, domain.DispositionSuspicious)

	check(t, "behavior.session_mismatch", domain.BehaviorFacts{SessionMismatch10m: 1}, 25, 0.8, domain.DispositionSuspicious)
	check(t, "behavior.session_mismatch", domain.BehaviorFacts{SessionMismatch10m: 3}, 45, 0.85, domain.DispositionConfirmedAbuse)

	check(t, "behavior.endpoint_abuse", domain.BehaviorFacts{EndpointAbuse10m: 5}, 20, 0.75, domain.DispositionSuspicious)
	check(t, "behavior.endpoint_abuse", domain.BehaviorFacts{EndpointAbuse10m: 15}, 40, 0.85, domain.DispositionConfirmedAbuse)
}
