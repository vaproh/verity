package sqlite

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
)

func approx(t *testing.T, what string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > 1e-9 {
		t.Fatalf("%s = %v, want %v", what, got, want)
	}
}

func ptrApprox(t *testing.T, what string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s = nil, want %v", what, want)
	}
	if math.Abs(*got-want) > 1e-9 {
		t.Fatalf("%s = %v, want %v", what, *got, want)
	}
}

func TestPercentileInterpolation(t *testing.T) {
	if p := percentile(nil, 0.5); p != nil {
		t.Fatalf("empty percentile = %v, want nil", *p)
	}
	one := percentile([]float64{7}, 0.95)
	ptrApprox(t, "single", one, 7)
	two := []float64{10, 20}
	ptrApprox(t, "p50 two", percentile(two, 0.5), 15)
	ptrApprox(t, "p95 two", percentile(two, 0.95), 19.5)
	five := []float64{5, 12, 20, 30, 40}
	ptrApprox(t, "p50 five", percentile(five, 0.5), 20)
	ptrApprox(t, "p95 five", percentile(five, 0.95), 38)
}

type analyticsFixture struct {
	s        *Store
	h0       time.Time
	from, to int64
}

func buildAnalyticsFixture(t *testing.T) *analyticsFixture {
	t.Helper()
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSiteFixture(t, s, "site_b", "Beta")

	h0 := base // 2026-01-01T00:00:00Z
	createSessionFixture(t, s, "ses_a", "site_a", h0.Add(-time.Hour))
	createSessionFixture(t, s, "ses_b", "site_b", h0.Add(-time.Hour))

	type chSpec struct {
		id, site, sess, provider string
		state                    domain.ChallengeState
		created                  time.Time
		issued, verified         *time.Time
		updated                  time.Time
		verifyMS                 *int
		riskBand, action         string
		attempts, maxAttempts    int
	}
	tp := func(d time.Duration) *time.Time { v := h0.Add(d); return &v }
	ip := func(v int) *int { return &v }
	specs := []chSpec{
		// site_a
		{id: "c1", site: "site_a", sess: "ses_a", provider: "arithmetic", state: domain.StateVerified,
			created: h0.Add(5 * time.Minute), issued: tp(5*time.Minute + time.Second), verified: tp(5*time.Minute + 4*time.Second),
			updated: h0.Add(5*time.Minute + 4*time.Second), verifyMS: ip(12), riskBand: "challenge", action: "signup", attempts: 1, maxAttempts: 3},
		{id: "c2", site: "site_a", sess: "ses_a", provider: "arithmetic", state: domain.StateVerified,
			created: h0.Add(70 * time.Minute), issued: tp(70 * time.Minute), verified: tp(70*time.Minute + 9*time.Second),
			updated: h0.Add(70*time.Minute + 9*time.Second), verifyMS: ip(20), riskBand: "challenge", action: "signup", attempts: 1, maxAttempts: 3},
		{id: "c3", site: "site_a", sess: "ses_a", provider: "image", state: domain.StateVerified,
			created: h0.Add(80 * time.Minute), issued: tp(80 * time.Minute), verified: tp(80*time.Minute + time.Second),
			updated: h0.Add(80*time.Minute + time.Second), verifyMS: ip(30), riskBand: "strong", action: "login", attempts: 1, maxAttempts: 3},
		{id: "c4", site: "site_a", sess: "ses_a", provider: "image", state: domain.StateExhausted,
			created: h0.Add(30 * time.Minute), updated: h0.Add(2*time.Hour + time.Minute), riskBand: "strong", action: "login", attempts: 3, maxAttempts: 3},
		{id: "c5", site: "site_a", sess: "ses_a", provider: "pow", state: domain.StateVerified,
			created: h0.Add(2*time.Hour + 5*time.Minute), issued: tp(2*time.Hour + 5*time.Minute), verified: tp(2*time.Hour + 5*time.Minute + 2*time.Second),
			updated: h0.Add(2*time.Hour + 5*time.Minute + 2*time.Second), verifyMS: ip(5), riskBand: "monitor", action: "login", attempts: 1, maxAttempts: 3},
		{id: "c6", site: "site_a", sess: "ses_a", provider: "passive", state: domain.StateVerified,
			created: h0.Add(time.Minute), issued: tp(time.Minute), verified: tp(time.Minute),
			updated: h0.Add(time.Minute), riskBand: "passive", action: "signup", attempts: 0, maxAttempts: 1},
		{id: "c7", site: "site_a", sess: "ses_a", provider: "passive", state: domain.StateVerified,
			created: h0.Add(61 * time.Minute), issued: tp(61 * time.Minute), verified: tp(61 * time.Minute),
			updated: h0.Add(61 * time.Minute), riskBand: "passive", action: "signup", attempts: 0, maxAttempts: 1},
		{id: "c8", site: "site_a", sess: "ses_a", provider: "arithmetic", state: domain.StateCreated,
			created: h0.Add(2*time.Hour + 30*time.Minute), updated: h0.Add(2*time.Hour + 30*time.Minute), riskBand: "", action: "", attempts: 0, maxAttempts: 3},
		// c9 created before window, verified inside window.
		{id: "c9", site: "site_a", sess: "ses_a", provider: "arithmetic", state: domain.StateVerified,
			created: h0.Add(-30 * time.Minute), issued: tp(20*time.Minute - 500*time.Millisecond), verified: tp(20 * time.Minute),
			updated: h0.Add(20 * time.Minute), riskBand: "challenge", action: "signup", attempts: 1, maxAttempts: 3},
		// c10 created inside window, verified after the window.
		{id: "c10", site: "site_a", sess: "ses_a", provider: "arithmetic", state: domain.StateVerified,
			created: h0.Add(2*time.Hour + 50*time.Minute), issued: tp(3*time.Hour + time.Minute - 11*time.Second), verified: tp(3*time.Hour + time.Minute),
			updated: h0.Add(3*time.Hour + time.Minute), verifyMS: ip(40), riskBand: "challenge", action: "signup", attempts: 1, maxAttempts: 3},
		// site_b
		{id: "b1", site: "site_b", sess: "ses_b", provider: "arithmetic", state: domain.StateVerified,
			created: h0.Add(10 * time.Minute), issued: tp(10 * time.Minute), verified: tp(10*time.Minute + 10*time.Second),
			updated: h0.Add(10*time.Minute + 10*time.Second), verifyMS: ip(100), riskBand: "challenge", action: "signup", attempts: 1, maxAttempts: 3},
		{id: "b2", site: "site_b", sess: "ses_b", provider: "pow", state: domain.StateExhausted,
			created: h0.Add(time.Hour), updated: h0.Add(time.Hour + 5*time.Minute), riskBand: "monitor", action: "login", attempts: 3, maxAttempts: 3},
		{id: "b3", site: "site_b", sess: "ses_b", provider: "passive", state: domain.StateVerified,
			created: h0.Add(2 * time.Minute), issued: tp(2 * time.Minute), verified: tp(2 * time.Minute),
			updated: h0.Add(2 * time.Minute), riskBand: "passive", action: "signup", attempts: 0, maxAttempts: 1},
	}
	for _, sp := range specs {
		if sp.updated.IsZero() {
			sp.updated = sp.created
		}
		ch := &domain.Challenge{
			ID: sp.id, SiteID: sp.site, SessionID: sp.sess, Provider: sp.provider, State: sp.state,
			Action: sp.action, Hostname: "app.example.com", Payload: []byte(`{}`), PublicPayload: []byte(`{}`),
			Attempts: sp.attempts, MaxAttempts: sp.maxAttempts, RiskBand: sp.riskBand,
			CreatedAt: sp.created, IssuedAt: sp.issued, VerifiedAt: sp.verified, VerifyMS: sp.verifyMS,
			ExpiresAt: sp.created.Add(30 * time.Minute), UpdatedAt: sp.updated,
		}
		mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge "+sp.id)
	}

	// Audit logs: risk.blocked events for site_a and site_b with boundaries.
	audits := []*domain.AuditLog{
		{TS: h0, SiteID: "site_a", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: h0.Add(15 * time.Minute), SiteID: "site_a", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: h0.Add(2*time.Hour + 10*time.Minute), SiteID: "site_a", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: h0.Add(65 * time.Minute), SiteID: "site_b", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: h0.Add(3 * time.Hour), SiteID: "site_a", Event: "risk.blocked", Data: []byte(`{}`)},     // to boundary: excluded
		{TS: h0.Add(-time.Millisecond), SiteID: "site_a", Event: "risk.blocked", Data: []byte(`{}`)}, // from-1ms: excluded
		{TS: h0.Add(20 * time.Minute), SiteID: "site_a", Event: "risk.decision", Data: []byte(`{"score":10}`)},
	}
	for _, e := range audits {
		mustNoErr(t, s.InsertAudit(ctx, e), "InsertAudit")
	}

	// Rate limit events.
	rates := []*domain.RateLimitEvent{
		{TS: h0.Add(time.Minute), Scope: "challenge", BucketKey: "b1", SiteID: "site_a"},
		{TS: h0.Add(2 * time.Minute), Scope: "login", BucketKey: "b2"}, // no site
		{TS: h0.Add(61 * time.Minute), Scope: "verify", BucketKey: "b3", SiteID: "site_a"},
		{TS: h0.Add(2*time.Hour + time.Minute), Scope: "siteverify", BucketKey: "b4", SiteID: "site_b"},
		{TS: h0.Add(3 * time.Minute), Scope: "token_reuse", BucketKey: "b5", SiteID: "site_a"}, // excluded scope
		{TS: h0.Add(3 * time.Hour), Scope: "challenge", BucketKey: "b6", SiteID: "site_a"},     // to boundary
		{TS: h0.Add(-time.Millisecond), Scope: "challenge", BucketKey: "b7", SiteID: "site_a"},
	}
	for _, e := range rates {
		mustNoErr(t, s.InsertRateLimitEvent(ctx, e), "InsertRateLimitEvent")
	}

	return &analyticsFixture{s: s, h0: h0, from: ms(h0), to: ms(h0.Add(3 * time.Hour))}
}

func assertBuckets(t *testing.T, what string, pts []domain.AnalyticsPoint, want []int, get func(domain.AnalyticsPoint) int) {
	t.Helper()
	if len(pts) != len(want) {
		t.Fatalf("%s: series len=%d, want %d", what, len(pts), len(want))
	}
	sum := 0
	for i, p := range pts {
		if got := get(p); got != want[i] {
			t.Fatalf("%s: bucket %d = %d, want %d (all: %+v)", what, i, got, want[i], pts)
		}
		sum += get(p)
	}
	_ = sum
}

func TestAnalyticsSiteFilterAndSeries(t *testing.T) {
	ctx := context.Background()
	f := buildAnalyticsFixture(t)
	h0 := f.h0
	h1 := h0.Add(time.Hour)
	h2 := h0.Add(2 * time.Hour)

	a, err := f.s.Analytics(ctx, "site_a", f.from, f.to, "hour")
	mustNoErr(t, err, "Analytics site_a")
	if a.From != f.from || a.To != f.to || a.Interval != "hour" {
		t.Fatalf("range fields: %+v", a)
	}
	if len(a.Series) != 3 {
		t.Fatalf("series len=%d, want 3", len(a.Series))
	}
	if a.Series[0].T != ms(h0) || a.Series[1].T != ms(h1) || a.Series[2].T != ms(h2) {
		t.Fatalf("bucket timestamps: %+v", a.Series)
	}

	// Totals.
	tot := a.Totals
	if tot.Requests != 9 || tot.ChallengesIssued != 7 || tot.PassiveApproved != 2 || tot.Verified != 5 ||
		tot.Failed != 1 || tot.Blocked != 3 || tot.RateLimited != 2 || a.RateLimitEvents != 2 {
		t.Fatalf("site_a totals: %+v rate_limit_events=%d", tot, a.RateLimitEvents)
	}
	approx(t, "site_a success_rate", tot.SuccessRate, 5.0/6.0)

	// Series values and sum equality.
	assertBuckets(t, "requests", a.Series, []int{3, 3, 3}, func(p domain.AnalyticsPoint) int { return p.Requests })
	assertBuckets(t, "verified", a.Series, []int{2, 2, 1}, func(p domain.AnalyticsPoint) int { return p.Verified })
	assertBuckets(t, "failed", a.Series, []int{0, 0, 1}, func(p domain.AnalyticsPoint) int { return p.Failed })
	assertBuckets(t, "blocked", a.Series, []int{2, 0, 1}, func(p domain.AnalyticsPoint) int { return p.Blocked })
	assertBuckets(t, "rate_limited", a.Series, []int{1, 1, 0}, func(p domain.AnalyticsPoint) int { return p.RateLimited })
	sum := 0
	for _, p := range a.Series {
		sum += p.Requests
	}
	if sum != tot.Requests {
		t.Fatalf("requests series sum %d != total %d", sum, tot.Requests)
	}

	// Challenge types.
	if len(a.ChallengeTypes) != 3 {
		t.Fatalf("challenge_types len=%d: %+v", len(a.ChallengeTypes), a.ChallengeTypes)
	}
	arith, image, pow := a.ChallengeTypes[0], a.ChallengeTypes[1], a.ChallengeTypes[2]
	if arith.Type != "arithmetic" || image.Type != "image" || pow.Type != "pow" {
		t.Fatalf("challenge_types order: %+v", a.ChallengeTypes)
	}
	if arith.Issued != 4 || arith.Verified != 3 || arith.Failed != 0 {
		t.Fatalf("arith counts: %+v", arith)
	}
	approx(t, "arith avg", arith.AvgVerifyMS, 24)
	ptrApprox(t, "arith p50", arith.P50CompletionMS, 3000)
	ptrApprox(t, "arith p95", arith.P95CompletionMS, 8400)

	if image.Issued != 2 || image.Verified != 1 || image.Failed != 1 {
		t.Fatalf("image counts: %+v", image)
	}
	approx(t, "image avg", image.AvgVerifyMS, 30)
	ptrApprox(t, "image p50", image.P50CompletionMS, 1000)
	ptrApprox(t, "image p95", image.P95CompletionMS, 1000)

	if pow.Issued != 1 || pow.Verified != 1 || pow.Failed != 0 {
		t.Fatalf("pow counts: %+v", pow)
	}
	approx(t, "pow avg", pow.AvgVerifyMS, 5)
	ptrApprox(t, "pow p50", pow.P50CompletionMS, 2000)
	ptrApprox(t, "pow p95", pow.P95CompletionMS, 2000)

	// Risk bands.
	wantBands := []domain.RiskBandStat{{Band: "challenge", Count: 3}, {Band: "passive", Count: 2}, {Band: "strong", Count: 2}, {Band: "monitor", Count: 1}}
	if len(a.RiskBands) != len(wantBands) {
		t.Fatalf("risk_bands: %+v", a.RiskBands)
	}
	for i, w := range wantBands {
		if a.RiskBands[i] != w {
			t.Fatalf("risk_bands[%d]=%+v, want %+v (all %+v)", i, a.RiskBands[i], w, a.RiskBands)
		}
	}
	for _, rb := range a.RiskBands {
		if rb.Band == "passive" && rb.Count != tot.PassiveApproved {
			t.Fatalf("passive band %d != passive_approved %d", rb.Count, tot.PassiveApproved)
		}
	}

	// Latency & completion.
	ptrApprox(t, "latency p50", a.Latency.VerifyP50MS, 20)
	ptrApprox(t, "latency p95", a.Latency.VerifyP95MS, 38)
	ptrApprox(t, "completion p50", a.Completion.P50MS, 3000)
	ptrApprox(t, "completion p95", a.Completion.P95MS, 10600)

	// Top actions.
	if len(a.TopActions) != 2 || a.TopActions[0] != (domain.ActionStat{Action: "signup", Count: 5}) ||
		a.TopActions[1] != (domain.ActionStat{Action: "login", Count: 3}) {
		t.Fatalf("top_actions: %+v", a.TopActions)
	}

	// --- All sites ---
	all, err := f.s.Analytics(ctx, "", f.from, f.to, "hour")
	mustNoErr(t, err, "Analytics all")
	at := all.Totals
	if at.Requests != 12 || at.ChallengesIssued != 9 || at.PassiveApproved != 3 || at.Verified != 6 ||
		at.Failed != 2 || at.Blocked != 4 || at.RateLimited != 4 || all.RateLimitEvents != 4 {
		t.Fatalf("all totals: %+v rle=%d", at, all.RateLimitEvents)
	}
	approx(t, "all success_rate", at.SuccessRate, 0.75)
	assertBuckets(t, "all requests", all.Series, []int{5, 4, 3}, func(p domain.AnalyticsPoint) int { return p.Requests })
	assertBuckets(t, "all verified", all.Series, []int{3, 2, 1}, func(p domain.AnalyticsPoint) int { return p.Verified })
	assertBuckets(t, "all failed", all.Series, []int{0, 1, 1}, func(p domain.AnalyticsPoint) int { return p.Failed })
	assertBuckets(t, "all blocked", all.Series, []int{2, 1, 1}, func(p domain.AnalyticsPoint) int { return p.Blocked })
	assertBuckets(t, "all rate_limited", all.Series, []int{2, 1, 1}, func(p domain.AnalyticsPoint) int { return p.RateLimited })

	if len(all.ChallengeTypes) != 3 {
		t.Fatalf("all challenge_types: %+v", all.ChallengeTypes)
	}
	aarith, aimage, apow := all.ChallengeTypes[0], all.ChallengeTypes[1], all.ChallengeTypes[2]
	if aarith.Type != "arithmetic" || aimage.Type != "image" || apow.Type != "pow" {
		t.Fatalf("all challenge_types order: %+v", all.ChallengeTypes)
	}
	if aarith.Issued != 5 || aarith.Verified != 4 || aarith.Failed != 0 {
		t.Fatalf("all arith: %+v", aarith)
	}
	approx(t, "all arith avg", aarith.AvgVerifyMS, 43)
	ptrApprox(t, "all arith p50", aarith.P50CompletionMS, 6000)
	ptrApprox(t, "all arith p95", aarith.P95CompletionMS, 9850)

	if aimage.Issued != 2 || aimage.Verified != 1 || aimage.Failed != 1 {
		t.Fatalf("all image: %+v", aimage)
	}
	approx(t, "all image avg", aimage.AvgVerifyMS, 30)
	ptrApprox(t, "all image p50", aimage.P50CompletionMS, 1000)
	ptrApprox(t, "all image p95", aimage.P95CompletionMS, 1000)

	if apow.Issued != 2 || apow.Verified != 1 || apow.Failed != 1 {
		t.Fatalf("all pow: %+v", apow)
	}
	approx(t, "all pow avg", apow.AvgVerifyMS, 5)
	ptrApprox(t, "all pow p50", apow.P50CompletionMS, 2000)
	ptrApprox(t, "all pow p95", apow.P95CompletionMS, 2000)

	wantAllBands := []domain.RiskBandStat{{Band: "challenge", Count: 4}, {Band: "passive", Count: 3}, {Band: "monitor", Count: 2}, {Band: "strong", Count: 2}}
	if len(all.RiskBands) != len(wantAllBands) {
		t.Fatalf("all risk_bands: %+v", all.RiskBands)
	}
	for i, w := range wantAllBands {
		if all.RiskBands[i] != w {
			t.Fatalf("all risk_bands[%d]=%+v, want %+v", i, all.RiskBands[i], w)
		}
	}
	ptrApprox(t, "all latency p50", all.Latency.VerifyP50MS, 25)
	ptrApprox(t, "all latency p95", all.Latency.VerifyP95MS, 85)
	ptrApprox(t, "all completion p50", all.Completion.P50MS, 6000)
	ptrApprox(t, "all completion p95", all.Completion.P95MS, 10750)
	if len(all.TopActions) != 2 || all.TopActions[0] != (domain.ActionStat{Action: "signup", Count: 7}) ||
		all.TopActions[1] != (domain.ActionStat{Action: "login", Count: 4}) {
		t.Fatalf("all top_actions: %+v", all.TopActions)
	}

	// --- Single-hour window boundaries (bucket H1 only) ---
	one, err := f.s.Analytics(ctx, "site_a", ms(h1), ms(h2), "hour")
	mustNoErr(t, err, "Analytics hour 2")
	if len(one.Series) != 1 || one.Series[0].T != ms(h1) {
		t.Fatalf("hour 2 series: %+v", one.Series)
	}
	// Requests in [h1,h2): c2, c3, c7 = 3. Verified: c2, c3 = 2. Failed: c4 updated at h2+1m (outside).
	if one.Totals.Requests != 3 || one.Totals.ChallengesIssued != 2 || one.Totals.PassiveApproved != 1 ||
		one.Totals.Verified != 2 || one.Totals.Failed != 0 || one.Totals.Blocked != 0 || one.Totals.RateLimited != 1 {
		t.Fatalf("hour 2 totals: %+v", one.Totals)
	}
	if one.Series[0].Requests != 3 || one.Series[0].Verified != 2 || one.Series[0].Failed != 0 ||
		one.Series[0].Blocked != 0 || one.Series[0].RateLimited != 1 {
		t.Fatalf("hour 2 point: %+v", one.Series[0])
	}
	if len(one.ChallengeTypes) != 2 {
		t.Fatalf("hour 2 types: %+v", one.ChallengeTypes)
	}
	// arithmetic issued c2=1, verified c2=1, avg 20, completion 9000
	ha := one.ChallengeTypes[0]
	if ha.Type != "arithmetic" || ha.Issued != 1 || ha.Verified != 1 || ha.Failed != 0 {
		t.Fatalf("hour 2 arith: %+v", ha)
	}
	approx(t, "hour2 arith avg", ha.AvgVerifyMS, 20)
	ptrApprox(t, "hour2 arith p50", ha.P50CompletionMS, 9000)
	// image issued c3=1, verified c3=1, failed 0 (c4 created earlier), avg 30
	hi := one.ChallengeTypes[1]
	if hi.Type != "image" || hi.Issued != 1 || hi.Verified != 1 || hi.Failed != 0 {
		t.Fatalf("hour 2 image: %+v", hi)
	}
	// risk bands: c2 challenge, c3 strong, c7 passive; all count 1 → alphabetical
	if len(one.RiskBands) != 3 || one.RiskBands[0].Band != "challenge" || one.RiskBands[1].Band != "passive" || one.RiskBands[2].Band != "strong" {
		t.Fatalf("hour 2 bands order: %+v", one.RiskBands)
	}
}

func TestAnalyticsDayIntervalAndZeroFill(t *testing.T) {
	ctx := context.Background()
	f := buildAnalyticsFixture(t)
	h0 := f.h0

	day, err := f.s.Analytics(ctx, "", ms(h0), ms(h0.Add(72*time.Hour)), "day")
	mustNoErr(t, err, "Analytics day")
	if day.Interval != "day" || len(day.Series) != 3 {
		t.Fatalf("day interval=%q len=%d", day.Interval, len(day.Series))
	}
	if day.Series[0].T != ms(h0) || day.Series[1].T != ms(h0.Add(24*time.Hour)) || day.Series[2].T != ms(h0.Add(48*time.Hour)) {
		t.Fatalf("day buckets: %+v", day.Series)
	}
	if day.Totals.Requests != 12 || day.Series[0].Requests != 12 || day.Series[1].Requests != 0 || day.Series[2].Requests != 0 {
		t.Fatalf("day requests: %+v series=%+v", day.Totals, day.Series)
	}
	// The 72h day window includes the h3 events: c10 verified (+1), one blocked at h3 (+1),
	// one rate limit event at h3 (+1).
	if day.Series[0].Verified != 7 || day.Series[1].Verified != 0 || day.Series[2].Verified != 0 {
		t.Fatalf("day verified: %+v", day.Series)
	}
	if day.Series[0].Failed != 2 || day.Series[0].Blocked != 5 || day.Series[0].RateLimited != 5 {
		t.Fatalf("day other series: %+v", day.Series[0])
	}

	// Window at the end of the day boundary: [h0+24h-1ms, h0+24h+1ms) spans two daily buckets.
	span, err := f.s.Analytics(ctx, "", ms(h0.Add(24*time.Hour-time.Millisecond)), ms(h0.Add(24*time.Hour+time.Millisecond)), "day")
	mustNoErr(t, err, "Analytics day boundary")
	if len(span.Series) != 2 || span.Series[0].T != ms(h0) || span.Series[1].T != ms(h0.Add(24*time.Hour)) {
		t.Fatalf("span buckets: %+v", span.Series)
	}
	// Empty window yields zero totals and no points.
	emptyWin, err := f.s.Analytics(ctx, "", f.from, f.from, "hour")
	mustNoErr(t, err, "Analytics empty window")
	if len(emptyWin.Series) != 0 || emptyWin.Totals.Requests != 0 {
		t.Fatalf("empty window: %+v", emptyWin)
	}
}

func TestAnalyticsEmptyDB(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	h0 := base
	from, to := ms(h0), ms(h0.Add(24*time.Hour))
	a, err := s.Analytics(ctx, "", from, to, "hour")
	mustNoErr(t, err, "Analytics empty")
	if a.Interval != "hour" || a.From != from || a.To != to {
		t.Fatalf("header: %+v", a)
	}
	if len(a.Series) != 24 {
		t.Fatalf("series len=%d, want 24", len(a.Series))
	}
	for i, p := range a.Series {
		wantT := ms(h0.Add(time.Duration(i) * time.Hour))
		if p.T != wantT || p.Requests != 0 || p.Verified != 0 || p.Failed != 0 || p.Blocked != 0 || p.RateLimited != 0 {
			t.Fatalf("series[%d]=%+v, want t=%d zeros", i, p, wantT)
		}
	}
	if a.Totals != (domain.AnalyticsTotals{}) || a.RateLimitEvents != 0 {
		t.Fatalf("totals not zero: %+v rle=%d", a.Totals, a.RateLimitEvents)
	}
	if a.ChallengeTypes == nil || len(a.ChallengeTypes) != 0 || a.RiskBands == nil || len(a.RiskBands) != 0 || a.TopActions == nil || len(a.TopActions) != 0 {
		t.Fatalf("slices not empty non-nil: %+v %+v %+v", a.ChallengeTypes, a.RiskBands, a.TopActions)
	}
	if a.Latency.VerifyP50MS != nil || a.Latency.VerifyP95MS != nil || a.Completion.P50MS != nil || a.Completion.P95MS != nil {
		t.Fatalf("percentiles not nil: %+v %+v", a.Latency, a.Completion)
	}

	// Day interval: 30 days zero-filled.
	d, err := s.Analytics(ctx, "missing", ms(h0), ms(h0.Add(30*24*time.Hour)), "day")
	mustNoErr(t, err, "Analytics empty day")
	if len(d.Series) != 30 || d.Interval != "day" {
		t.Fatalf("day empty: interval=%q len=%d", d.Interval, len(d.Series))
	}
	// Unknown interval falls back to hour.
	u, err := s.Analytics(ctx, "", from, ms(h0.Add(2*time.Hour)), "week")
	mustNoErr(t, err, "Analytics unknown interval")
	if u.Interval != "hour" || len(u.Series) != 2 {
		t.Fatalf("unknown interval: %q len=%d", u.Interval, len(u.Series))
	}
}

func TestSiteStats24h(t *testing.T) {
	ctx := context.Background()
	f := buildAnalyticsFixture(t)
	h0 := f.h0
	now := h0.Add(3*time.Hour + 2*time.Minute)

	// site_a challenges created >= now-24h: c1..c10 including c9 (created h0-30m) = 10.
	// non-passive verified >= now-24h: c1, c2, c3, c5, c9, c10 = 6.
	// passive verified >= now-24h: c6, c7 = 2.
	st, err := f.s.SiteStats24h(ctx, "site_a", now)
	mustNoErr(t, err, "SiteStats24h site_a")
	if st.Requests24h != 10 || st.Verified24h != 6 || st.Passive24h != 2 {
		t.Fatalf("site_a stats: %+v", st)
	}

	// site_b: b1, b2, b3 created in window = 3; verified non-passive = b1 = 1; passive = b3 = 1.
	st, err = f.s.SiteStats24h(ctx, "site_b", now)
	mustNoErr(t, err, "SiteStats24h site_b")
	if st.Requests24h != 3 || st.Verified24h != 1 || st.Passive24h != 1 {
		t.Fatalf("site_b stats: %+v", st)
	}

	// Far future: nothing in last 24h.
	st, err = f.s.SiteStats24h(ctx, "site_a", h0.Add(10*24*time.Hour))
	mustNoErr(t, err, "SiteStats24h future")
	if st.Requests24h != 0 || st.Verified24h != 0 || st.Passive24h != 0 {
		t.Fatalf("future stats: %+v", st)
	}
}
