package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

func TestPublicArenaStatsEmpty(t *testing.T) {
	s := newTestStore(t)
	st, err := s.PublicArenaStats(context.Background(), base)
	mustNoErr(t, err, "PublicArenaStats empty")
	if st != (storage.ArenaStats{}) {
		t.Fatalf("empty stats = %+v, want zeros", st)
	}
}

func TestPublicArenaStatsCounts(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSiteFixture(t, s, "site_b", "Beta")
	internal := &domain.Site{ID: "site_internal", Name: "Internal", Internal: true, CreatedAt: base, UpdatedAt: base}
	cfg := domain.DefaultSiteConfig()
	mustNoErr(t, s.CreateSite(ctx, internal, &cfg, &domain.SiteKey{
		ID: "key_internal", SiteID: internal.ID, PublicKey: "pub_internal", SecretHash: "sec_internal", CreatedAt: base,
	}), "CreateSite internal")
	createSessionFixture(t, s, "ses_a", "site_a", base.Add(-time.Hour))
	createSessionFixture(t, s, "ses_b", "site_b", base.Add(-time.Hour))
	createSessionFixture(t, s, "ses_i", "site_internal", base.Add(-time.Hour))

	since := base
	mk := func(id, siteID, sessID, provider string, state domain.ChallengeState, created time.Time, verified *time.Time) {
		ch := challengeFixture(id, siteID, sessID, provider, created)
		ch.State = state
		ch.VerifiedAt = verified
		if verified != nil {
			ch.UpdatedAt = *verified
		}
		mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge "+id)
	}
	tp := func(d time.Duration) *time.Time { v := base.Add(d); return &v }
	// In window.
	mk("c1", "site_a", "ses_a", "arithmetic", domain.StateVerified, base.Add(5*time.Minute), tp(5*time.Minute+4*time.Second))
	mk("c3", "site_b", "ses_b", "passive", domain.StateVerified, base.Add(time.Minute), tp(time.Minute))
	mk("c4", "site_b", "ses_b", "arithmetic", domain.StateIssued, base.Add(10*time.Minute), nil)
	// Verified in window but created before it: counts as verified only.
	mk("c2", "site_a", "ses_a", "arithmetic", domain.StateVerified, base.Add(-30*time.Minute), tp(2*time.Minute))
	// Boundary: 1ms before the window, excluded everywhere.
	mk("c6", "site_a", "ses_a", "arithmetic", domain.StateVerified, base.Add(-time.Minute), tp(-time.Millisecond))
	// Internal site never contributes.
	mk("ci", "site_internal", "ses_i", "arithmetic", domain.StateVerified, base.Add(time.Minute), tp(time.Minute))

	// Consumed tokens: c1 and c2 count; c3 is internal; c4 unconsumed; c6 before window.
	tokens := []struct {
		id, ch, site, sess string
		consumed           any
	}{
		{"t1", "c1", "site_a", "ses_a", ms(base.Add(6 * time.Minute))},
		{"t2", "c2", "site_a", "ses_a", ms(base.Add(3 * time.Minute))},
		{"t3", "c3", "site_b", "ses_b", nil},
		{"ti", "ci", "site_internal", "ses_i", ms(base.Add(2 * time.Minute))},
		{"t6", "c6", "site_a", "ses_a", ms(base.Add(-time.Millisecond))},
	}
	for _, tok := range tokens {
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO verification_tokens(id, token_hash, site_id, challenge_id, session_id, action, hostname, created_at, expires_at, consumed_at, consumed_ip_hash)
			 VALUES(?, ?, ?, ?, ?, 'signup', 'app.example.com', ?, ?, ?, '')`,
			tok.id, "thash_"+tok.id, tok.site, tok.ch, tok.sess,
			ms(base.Add(-time.Minute)), ms(base.Add(time.Hour)), tok.consumed)
		mustNoErr(t, err, "insert token "+tok.id)
	}

	audits := []*domain.AuditLog{
		{TS: base.Add(time.Minute), SiteID: "site_a", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: base.Add(2 * time.Minute), SiteID: "site_b", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: base.Add(3 * time.Minute), SiteID: "site_internal", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: base.Add(-time.Millisecond), SiteID: "site_a", Event: "risk.blocked", Data: []byte(`{}`)},
		{TS: base.Add(4 * time.Minute), SiteID: "site_a", Event: "agent.blocked", Data: []byte(`{}`)},
		{TS: base.Add(5 * time.Minute), SiteID: "site_a", Event: "agent.policy_decision", Data: []byte(`{"class":"crawler","access":"limited"}`)},
		{TS: base.Add(6 * time.Minute), SiteID: "site_b", Event: "agent.policy_decision", Data: []byte(`{"class":"crawler","access":"full"}`)},
		{TS: base.Add(-time.Millisecond), SiteID: "site_a", Event: "agent.policy_decision", Data: []byte(`{"access":"limited"}`)},
		{TS: base.Add(7 * time.Minute), SiteID: "site_a", Event: "integrity.canary_hit", Data: []byte(`{}`)},
		{TS: base.Add(8 * time.Minute), SiteID: "site_b", Event: "integrity.canary_hit", Data: []byte(`{}`)},
		{TS: base.Add(9 * time.Minute), SiteID: "site_internal", Event: "integrity.canary_hit", Data: []byte(`{}`)},
	}
	for _, e := range audits {
		mustNoErr(t, s.InsertAudit(ctx, e), "InsertAudit "+e.Event)
	}

	st, err := s.PublicArenaStats(ctx, since)
	mustNoErr(t, err, "PublicArenaStats")
	want := storage.ArenaStats{
		ChallengesCreated:  3, // c1, c3, c4
		ChallengesVerified: 2, // c1, c2 (passive excluded)
		TokensVerified:     2, // t1, t2
		Blocked:            2,
		AgentBlocked:       1,
		AgentLimited:       1,
		IntegrityHits:      2,
	}
	if st != want {
		t.Fatalf("stats = %+v, want %+v", st, want)
	}
}
