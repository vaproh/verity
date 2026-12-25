package sqlite

import (
	"context"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
)

func TestCleanup(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")

	now := base.Add(100 * 24 * time.Hour)
	const retentionDays = 30
	oldCreated := now.Add(-40 * 24 * time.Hour)
	recentCreated := now.Add(-10 * 24 * time.Hour)

	// Sessions.
	mkSess := func(id string, expires time.Time) {
		mustNoErr(t, s.CreateSession(ctx, &domain.Session{
			ID: id, SiteID: "site_a", TokenHash: "hash_" + id,
			CreatedAt: now.Add(-50 * 24 * time.Hour), LastSeenAt: now.Add(-50 * 24 * time.Hour), ExpiresAt: expires,
		}), "CreateSession "+id)
	}
	mkSess("sess_orphan_old", now.Add(-40*24*time.Hour))    // expired before retention, no challenges → delete
	mkSess("sess_ref_by_recent", now.Add(-40*24*time.Hour)) // expired before retention, recent challenge → keep
	mkSess("sess_orphan_old_ch", now.Add(-40*24*time.Hour)) // expired before retention, only old challenge → delete after challenge removal
	mkSess("sess_recent", now.Add(24*time.Hour))            // not expired → keep

	// Challenges + tokens.
	mkCh := func(id, sess string, state domain.ChallengeState, created, expires, updated time.Time) {
		ch := challengeFixture(id, "site_a", sess, domain.ProviderArithmetic, created)
		ch.State = state
		ch.ExpiresAt = expires
		ch.UpdatedAt = updated
		mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge "+id)
	}
	mkTok := func(id, chID, sess string, created, expires time.Time) {
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO verification_tokens(id, token_hash, site_id, challenge_id, session_id, action, hostname, created_at, expires_at)
			 VALUES(?, ?, 'site_a', ?, ?, 'signup', 'h', ?, ?)`,
			id, "th_"+id, chID, sess, ms(created), ms(expires))
		mustNoErr(t, err, "insert token "+id)
	}

	// Old challenge (older than retention) with expired token → both deleted.
	mkCh("old_ch", "sess_orphan_old_ch", domain.StateVerified, oldCreated, oldCreated.Add(time.Minute), oldCreated.Add(time.Minute))
	mkTok("old_tok", "old_ch", "sess_orphan_old_ch", oldCreated, oldCreated.Add(2*time.Minute))

	// Old challenge with a still-unexpired token → challenge deleted, token cascades.
	mkCh("old_ch_fresh_tok", "sess_orphan_old_ch", domain.StateVerified, oldCreated.Add(time.Second), oldCreated.Add(time.Minute), oldCreated.Add(time.Minute))
	mkTok("fresh_tok_on_old_ch", "old_ch_fresh_tok", "sess_orphan_old_ch", recentCreated, now.Add(time.Hour))

	// Recent challenge kept with live token.
	mkCh("recent_ch", "sess_ref_by_recent", domain.StateVerified, recentCreated, recentCreated.Add(time.Minute), recentCreated.Add(time.Minute))
	mkTok("recent_tok", "recent_ch", "sess_ref_by_recent", recentCreated, now.Add(time.Hour))

	// Recent challenge with token expired more than 24h ago → token deleted, challenge kept.
	mkCh("recent_ch_exp_tok", "sess_recent", domain.StateExhausted, recentCreated, recentCreated.Add(time.Minute), recentCreated.Add(time.Minute))
	mkTok("expired_tok", "recent_ch_exp_tok", "sess_recent", recentCreated, now.Add(-25*time.Hour))

	// Open challenge expired > 24h ago → deleted by step 6.
	mkCh("open_stale", "sess_recent", domain.StateIssued, recentCreated, now.Add(-25*time.Hour), recentCreated)

	// Open challenge expired 2h ago (recent) → kept.
	mkCh("open_recent_exp", "sess_recent", domain.StateFailed, recentCreated, now.Add(-2*time.Hour), recentCreated)

	// Audit logs.
	mkAudit := func(ts time.Time) {
		mustNoErr(t, s.InsertAudit(ctx, &domain.AuditLog{TS: ts, SiteID: "site_a", Actor: "system", Event: "test", Data: []byte(`{}`)}), "InsertAudit")
	}
	mkAudit(now.Add(-40 * 24 * time.Hour)) // deleted
	mkAudit(now.Add(-30 * 24 * time.Hour)) // boundary == cutoff → kept (strict <)
	mkAudit(now.Add(-10 * 24 * time.Hour)) // kept

	// Rate limit events.
	mkRate := func(ts time.Time) {
		mustNoErr(t, s.InsertRateLimitEvent(ctx, &domain.RateLimitEvent{TS: ts, Scope: "challenge", BucketKey: "b", SiteID: "site_a"}), "InsertRateLimitEvent")
	}
	mkRate(now.Add(-8 * 24 * time.Hour)) // deleted
	mkRate(now.Add(-7 * 24 * time.Hour)) // boundary → kept
	mkRate(now.Add(-6 * 24 * time.Hour)) // kept

	mustNoErr(t, s.Cleanup(ctx, now, retentionDays), "Cleanup")
	// Idempotent.
	mustNoErr(t, s.Cleanup(ctx, now, retentionDays), "Cleanup again")

	count := func(table string) int {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		return n
	}
	idExists := func(table, id string) bool {
		t.Helper()
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table+" WHERE id = ?", id).Scan(&n); err != nil {
			t.Fatalf("exists %s %s: %v", table, id, err)
		}
		return n > 0
	}

	// Sessions.
	if idExists("sessions", "sess_orphan_old") {
		t.Fatal("unreferenced expired session was not deleted")
	}
	if !idExists("sessions", "sess_ref_by_recent") {
		t.Fatal("session referenced by recent challenge was deleted")
	}
	if idExists("sessions", "sess_orphan_old_ch") {
		t.Fatal("session left orphaned after old challenge removal was not deleted")
	}
	if !idExists("sessions", "sess_recent") {
		t.Fatal("unexpired recent session was deleted")
	}

	// Challenges.
	for _, id := range []string{"old_ch", "old_ch_fresh_tok", "open_stale"} {
		if idExists("challenges", id) {
			t.Fatalf("challenge %s should have been deleted", id)
		}
	}
	for _, id := range []string{"recent_ch", "recent_ch_exp_tok", "open_recent_exp"} {
		if !idExists("challenges", id) {
			t.Fatalf("challenge %s should have been kept", id)
		}
	}
	if count("challenges") != 3 {
		t.Fatalf("challenges count=%d, want 3", count("challenges"))
	}

	// Tokens.
	for _, id := range []string{"old_tok", "fresh_tok_on_old_ch", "expired_tok"} {
		if idExists("verification_tokens", id) {
			t.Fatalf("token %s should have been deleted", id)
		}
	}
	if !idExists("verification_tokens", "recent_tok") {
		t.Fatal("recent live token was deleted")
	}
	if count("verification_tokens") != 1 {
		t.Fatalf("tokens count=%d, want 1", count("verification_tokens"))
	}

	// Audit logs: boundary + recent kept, old removed.
	if count("audit_logs") != 2 {
		t.Fatalf("audit_logs count=%d, want 2", count("audit_logs"))
	}
	if n, err := s.CountEventsSince(ctx, "challenge", "b", "", now.Add(-100*24*time.Hour)); err != nil || n != 2 {
		t.Fatalf("rate limit events kept=%d err=%v, want 2", n, err)
	}
	if count("rate_limits") != 2 {
		t.Fatalf("rate_limits count=%d, want 2", count("rate_limits"))
	}
}
