package sqlite

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
)

func TestAuditInsertListAndFilters(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	// Defaults: zero TS → now, empty level → info, empty data → {}.
	def := &domain.AuditLog{Event: "test.default", Actor: "tester"}
	before := time.Now().Add(-time.Second)
	mustNoErr(t, s.InsertAudit(ctx, def), "InsertAudit default")
	after := time.Now().Add(time.Second)
	if def.ID == 0 {
		t.Fatal("InsertAudit did not set ID")
	}
	if def.TS.Before(before) || def.TS.After(after) {
		t.Fatalf("default TS not now: %v", def.TS)
	}
	if def.Level != "info" {
		t.Fatalf("default level=%q", def.Level)
	}
	rows, err := s.ListAudit(ctx, "", "test.default", 10)
	mustNoErr(t, err, "ListAudit default")
	if len(rows) != 1 || string(rows[0].Data) != "{}" || rows[0].Level != "info" || rows[0].Actor != "tester" {
		t.Fatalf("default audit row: %+v", rows[0])
	}

	// Explicit entries: ordering by ts DESC, id DESC.
	entries := []*domain.AuditLog{
		{TS: base, SiteID: "site_a", Actor: "admin", Event: "site.created", Level: "info", Message: "one", Data: json.RawMessage(`{"n":1}`)},
		{TS: base.Add(time.Minute), SiteID: "site_a", Actor: "admin", Event: "site.updated", Level: "warn", Message: "two", Data: json.RawMessage(`{"n":2}`)},
		{TS: base.Add(time.Minute), SiteID: "site_b", Actor: "system", Event: "risk.blocked", Level: "warn", Message: "three"},
		{TS: base.Add(2 * time.Minute), SiteID: "site_a", Actor: "system", Event: "risk.blocked", Level: "error", Message: "four"},
		{TS: base.Add(-time.Minute), SiteID: "", Actor: "system", Event: "server.start", Level: "info", Message: "five"},
	}
	for _, e := range entries {
		mustNoErr(t, s.InsertAudit(ctx, e), "InsertAudit")
		if e.ID == 0 {
			t.Fatal("ID not set")
		}
	}
	// Same-ts tie-break: later insert first (id DESC).
	if entries[2].ID <= entries[1].ID {
		t.Fatal("expected increasing IDs")
	}
	all, err := s.ListAudit(ctx, "", "", 100)
	mustNoErr(t, err, "ListAudit all")
	// Expect order: risk.blocked (2m), risk.blocked (1m, site_b id higher), site.updated (1m), site.created, server.start, default(now far later!)
	// Note: default row has TS=now (2026-...), which is later than base; find it first.
	if len(all) != 6 {
		t.Fatalf("ListAudit len=%d, want 6", len(all))
	}
	if all[0].Event != "test.default" {
		t.Fatalf("newest should be default-now row, got %+v", all[0])
	}
	if all[1].Event != "risk.blocked" || all[1].Message != "four" {
		t.Fatalf("all[1]=%+v", all[1])
	}
	if all[2].Event != "risk.blocked" || all[2].Message != "three" || all[3].Event != "site.updated" || all[4].Event != "site.created" || all[5].Event != "server.start" {
		t.Fatalf("unexpected order: %s %s %s %s %s", all[1].Event, all[2].Event, all[3].Event, all[4].Event, all[5].Event)
	}
	if string(all[4].Data) != `{"n":1}` || all[4].Message != "one" || all[4].Actor != "admin" || !all[4].TS.Equal(base) || all[4].SiteID != "site_a" {
		t.Fatalf("data roundtrip: %+v", all[4])
	}

	// Site filter.
	siteA, _ := s.ListAudit(ctx, "site_a", "", 100)
	if len(siteA) != 3 {
		t.Fatalf("site_a audit len=%d, want 3", len(siteA))
	}
	for _, e := range siteA {
		if e.SiteID != "site_a" {
			t.Fatalf("site filter leaked: %+v", e)
		}
	}
	// Event filter.
	blocked, _ := s.ListAudit(ctx, "", "risk.blocked", 100)
	if len(blocked) != 2 {
		t.Fatalf("risk.blocked len=%d, want 2", len(blocked))
	}
	// Both filters.
	both, _ := s.ListAudit(ctx, "site_a", "risk.blocked", 100)
	if len(both) != 1 || both[0].Message != "four" {
		t.Fatalf("site_a risk.blocked: %+v", both)
	}
	// Limit: 0 → default 100; 2 → 2 newest.
	limited, _ := s.ListAudit(ctx, "", "", 2)
	if len(limited) != 2 || limited[0].Event != "test.default" || limited[1].Message != "four" {
		t.Fatalf("limit 2: %+v", limited)
	}
	neg, _ := s.ListAudit(ctx, "", "", -5)
	if len(neg) != 6 {
		t.Fatalf("negative limit len=%d, want 6", len(neg))
	}
	// No matches → empty non-nil slice.
	none, err := s.ListAudit(ctx, "no_such_site", "", 10)
	mustNoErr(t, err, "ListAudit none")
	if none == nil || len(none) != 0 {
		t.Fatalf("none: %#v", none)
	}
}

func TestRateLimitEventsAndCounts(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	// Zero TS defaults to now.
	auto := &domain.RateLimitEvent{Scope: "challenge", BucketKey: "b_auto"}
	mustNoErr(t, s.InsertRateLimitEvent(ctx, auto), "InsertRateLimitEvent default")
	if auto.ID == 0 || auto.TS.IsZero() {
		t.Fatalf("defaults not set: %+v", auto)
	}

	evs := []*domain.RateLimitEvent{
		{TS: base, Scope: "challenge", BucketKey: "bucket1", SiteID: "site_a", Detail: "d1"},
		{TS: base.Add(time.Second), Scope: "challenge", BucketKey: "bucket1", SiteID: "site_a", Detail: "d2"},
		{TS: base.Add(2 * time.Second), Scope: "challenge", BucketKey: "bucket2", SiteID: "site_a"},
		{TS: base.Add(3 * time.Second), Scope: "challenge", BucketKey: "bucket1", SiteID: "site_b"},
		{TS: base.Add(4 * time.Second), Scope: "verify", BucketKey: "bucket1", SiteID: "site_a"},
		{TS: base.Add(-time.Second), Scope: "challenge", BucketKey: "bucket1", SiteID: "site_a"},
	}
	for _, e := range evs {
		mustNoErr(t, s.InsertRateLimitEvent(ctx, e), "InsertRateLimitEvent")
		if e.ID == 0 {
			t.Fatal("ID not set")
		}
	}

	// CountEventsSince is inclusive at since.
	n, err := s.CountEventsSince(ctx, "challenge", "bucket1", "site_a", base)
	mustNoErr(t, err, "CountEventsSince")
	if n != 2 {
		t.Fatalf("count=%d, want 2", n)
	}
	// Empty bucket and site mean no filter on those. The default-TS event (now) also matches.
	n, _ = s.CountEventsSince(ctx, "challenge", "", "", base)
	if n != 5 {
		t.Fatalf("count all challenge=%d, want 5", n)
	}
	// Site only.
	n, _ = s.CountEventsSince(ctx, "challenge", "", "site_a", base)
	if n != 3 {
		t.Fatalf("count site_a challenge=%d, want 3", n)
	}
	// Bucket only.
	n, _ = s.CountEventsSince(ctx, "challenge", "bucket1", "", base)
	if n != 3 {
		t.Fatalf("count bucket1 challenge=%d, want 3", n)
	}
	// Since in the future.
	n, _ = s.CountEventsSince(ctx, "challenge", "", "", time.Now().Add(time.Hour))
	if n != 0 {
		t.Fatalf("count future=%d, want 0", n)
	}
	// Scope with no events.
	n, _ = s.CountEventsSince(ctx, "siteverify", "", "", base)
	if n != 0 {
		t.Fatalf("count siteverify=%d, want 0", n)
	}
}

func TestRiskDecisions(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)

	insert := func(ts time.Time, site, data string) {
		t.Helper()
		mustNoErr(t, s.InsertAudit(ctx, &domain.AuditLog{
			TS: ts, SiteID: site, Actor: "system", Event: "risk.decision", Level: "info", Data: json.RawMessage(data),
		}), "InsertAudit")
	}
	data1 := `{"session_id":"ses_1","challenge_id":"chl_1","score":12,"band":"passive","action":"allow","signals":[{"name":"ua","category":"useragent","value":"ok","confidence":0.9,"available":true,"explanation":"fine","disposition":"normal","points":0}],"summary":"low risk"}`
	data2 := `{"session_id":"ses_2","challenge_id":"","score":95,"band":"block","action":"block","signals":[],"summary":"abuse"}`
	insert(base, "site_a", data1)
	insert(base.Add(time.Minute), "site_b", data2)
	insert(base.Add(2*time.Minute), "site_a", `{not json`)
	insert(base.Add(3*time.Minute), "site_a", `{"score":50,"band":"challenge","action":"challenge"}`)
	// Non risk.decision rows ignored.
	mustNoErr(t, s.InsertAudit(ctx, &domain.AuditLog{TS: base.Add(4 * time.Minute), SiteID: "site_a", Event: "risk.blocked", Data: json.RawMessage(data1)}), "InsertAudit other")

	decisions, err := s.RiskDecisions(ctx, "site_a", 50)
	mustNoErr(t, err, "RiskDecisions")
	if len(decisions) != 2 {
		t.Fatalf("RiskDecisions len=%d, want 2 (malformed skipped): %+v", len(decisions), decisions)
	}
	d0 := decisions[0]
	if d0.Score != 50 || d0.Band != "challenge" || d0.Action != "challenge" || d0.SiteID != "site_a" || !d0.TS.Equal(base.Add(3*time.Minute)) {
		t.Fatalf("decision[0]: %+v", d0)
	}
	if d0.SessionID != "" || d0.ChallengeID != "" || len(d0.Signals) != 0 {
		t.Fatalf("decision[0] extras: %+v", d0)
	}
	d1 := decisions[1]
	if d1.SessionID != "ses_1" || d1.ChallengeID != "chl_1" || d1.Score != 12 || d1.Band != "passive" ||
		d1.Action != "allow" || d1.Summary != "low risk" || !d1.TS.Equal(base) || d1.SiteID != "site_a" {
		t.Fatalf("decision[1]: %+v", d1)
	}
	wantSignals := []domain.Signal{{Name: "ua", Category: "useragent", Value: "ok", Confidence: 0.9, Available: true, Explanation: "fine", Disposition: "normal", Points: 0}}
	if !reflect.DeepEqual(d1.Signals, wantSignals) {
		t.Fatalf("signals: %+v", d1.Signals)
	}

	// All sites, newest first.
	all, err := s.RiskDecisions(ctx, "", 50)
	mustNoErr(t, err, "RiskDecisions all")
	if len(all) != 3 {
		t.Fatalf("all decisions len=%d, want 3", len(all))
	}
	if all[0].SiteID != "site_a" || all[1].SiteID != "site_b" || all[2].SiteID != "site_a" || all[1].Score != 95 {
		t.Fatalf("all decisions order: %+v", all)
	}
	// Limit.
	lim, _ := s.RiskDecisions(ctx, "", 1)
	if len(lim) != 1 || lim[0].SiteID != "site_a" || lim[0].Score != 50 {
		t.Fatalf("limit 1: %+v", lim)
	}
	// Empty / none.
	none, err := s.RiskDecisions(ctx, "missing_site", 10)
	mustNoErr(t, err, "RiskDecisions none")
	if none == nil || len(none) != 0 {
		t.Fatalf("none: %#v", none)
	}
}
