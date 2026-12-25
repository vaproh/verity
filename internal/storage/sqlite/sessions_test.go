package sqlite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

func TestSessions(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")

	created := base
	sess := &domain.Session{
		ID: "ses_1", SiteID: "site_a", TokenHash: "hash_1", UAHash: "ua1", IPHash: "ip1",
		CreatedAt: created, LastSeenAt: created, ExpiresAt: created.Add(24 * time.Hour),
	}
	mustNoErr(t, s.CreateSession(ctx, sess), "CreateSession")
	// Duplicate token hash -> conflict.
	dup := *sess
	dup.ID = "ses_2"
	if err := s.CreateSession(ctx, &dup); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("duplicate session err=%v, want ErrConflict", err)
	}

	got, err := s.GetSessionByTokenHash(ctx, "hash_1")
	mustNoErr(t, err, "GetSessionByTokenHash")
	if got.ID != "ses_1" || got.SiteID != "site_a" || got.UAHash != "ua1" || got.IPHash != "ip1" ||
		!got.CreatedAt.Equal(created) || !got.ExpiresAt.Equal(created.Add(24*time.Hour)) ||
		!got.LastSeenAt.Equal(created) {
		t.Fatalf("unexpected session: %+v", got)
	}
	if _, err := s.GetSessionByTokenHash(ctx, "nope"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("missing session err=%v", err)
	}

	touchAt := created.Add(time.Hour)
	mustNoErr(t, s.TouchSession(ctx, "ses_1", touchAt), "TouchSession")
	got, _ = s.GetSessionByTokenHash(ctx, "hash_1")
	if !got.LastSeenAt.Equal(touchAt) {
		t.Fatalf("last_seen_at=%v, want %v", got.LastSeenAt, touchAt)
	}
	if !got.ExpiresAt.Equal(created.Add(24 * time.Hour)) {
		t.Fatalf("TouchSession extended expires_at: %v", got.ExpiresAt)
	}

	mustNoErr(t, s.IncrementSessionCounters(ctx, "ses_1", 1, 2, 3), "IncrementSessionCounters")
	mustNoErr(t, s.IncrementSessionCounters(ctx, "ses_1", 1, 0, 1), "IncrementSessionCounters 2")
	got, _ = s.GetSessionByTokenHash(ctx, "hash_1")
	if got.VerifiedCount != 2 || got.ChallengeCount != 2 || got.FailedCount != 4 {
		t.Fatalf("counters = %+v", got)
	}

	// Session stats: challenges in last 10m and failed attempts.
	since := created.Add(50 * time.Minute)
	addCh := func(id, provider string, created time.Time, mutate func(*domain.Challenge)) {
		ch := challengeFixture(id, "site_a", "ses_1", provider, created)
		if mutate != nil {
			mutate(ch)
		}
		mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge")
	}
	addCh("c_old", domain.ProviderPoW, since.Add(-time.Second), nil)
	addCh("c_created", domain.ProviderPoW, since.Add(time.Second), nil)
	addCh("c_issued", domain.ProviderPoW, since.Add(2*time.Second), func(ch *domain.Challenge) {
		ch.State = domain.StateIssued
		ch.Attempts = 1
	})
	// Verified with 2 attempts: attempts > 1 is false → not failed.
	addCh("c_verified1", domain.ProviderArithmetic, since.Add(3*time.Second), func(ch *domain.Challenge) {
		ch.State = domain.StateVerified
		ch.Attempts = 1
	})
	// Verified with 2 attempts → counts as a failed attempt.
	addCh("c_verified2", domain.ProviderArithmetic, since.Add(4*time.Second), func(ch *domain.Challenge) {
		ch.State = domain.StateVerified
		ch.Attempts = 2
	})
	addCh("c_failed", domain.ProviderArithmetic, since.Add(5*time.Second), func(ch *domain.Challenge) {
		ch.State = domain.StateFailed
		ch.Attempts = 1
	})
	addCh("c_exhausted", domain.ProviderArithmetic, since.Add(6*time.Second), func(ch *domain.Challenge) {
		ch.State = domain.StateExhausted
		ch.Attempts = 3
	})

	stats, err := s.SessionStatsSince(ctx, "ses_1", since)
	mustNoErr(t, err, "SessionStatsSince")
	// In window: c_created, c_issued, c_verified1, c_verified2, c_failed, c_exhausted = 6
	if stats.ChallengeCount10m != 6 {
		t.Fatalf("ChallengeCount10m=%d, want 6", stats.ChallengeCount10m)
	}
	// Failed: c_issued (1>0), c_verified2 (2>1), c_failed (1>0), c_exhausted (3>0) = 4
	if stats.FailedCount10m != 4 {
		t.Fatalf("FailedCount10m=%d, want 4", stats.FailedCount10m)
	}
	stats, _ = s.SessionStatsSince(ctx, "ses_missing", since)
	if stats.ChallengeCount10m != 0 || stats.FailedCount10m != 0 {
		t.Fatalf("missing session stats = %+v", stats)
	}
}
