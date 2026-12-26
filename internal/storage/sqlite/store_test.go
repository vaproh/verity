package sqlite

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "verity.db"), 4)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

var base = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func mustNoErr(t *testing.T, err error, what string) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
}

func createSiteFixture(t *testing.T, s *Store, id, name string) (*domain.Site, *domain.SiteConfig, *domain.SiteKey) {
	t.Helper()
	ctx := context.Background()
	site := &domain.Site{ID: id, Name: name, CreatedAt: base, UpdatedAt: base}
	cfg := domain.DefaultSiteConfig()
	key := &domain.SiteKey{
		ID: "key_" + id, SiteID: id, PublicKey: "pub_" + id, SecretHash: "sec_" + id,
		CreatedAt: base,
	}
	mustNoErr(t, s.CreateSite(ctx, site, &cfg, key), "CreateSite")
	return site, &cfg, key
}

func createSessionFixture(t *testing.T, s *Store, id, siteID string, created time.Time) *domain.Session {
	t.Helper()
	ctx := context.Background()
	sess := &domain.Session{
		ID: id, SiteID: siteID, TokenHash: "hash_" + id, UAHash: "ua", IPHash: "ip",
		CreatedAt: created, LastSeenAt: created, ExpiresAt: created.Add(24 * time.Hour),
	}
	mustNoErr(t, s.CreateSession(ctx, sess), "CreateSession")
	return sess
}

func challengeFixture(id, siteID, sessionID, provider string, created time.Time) *domain.Challenge {
	return &domain.Challenge{
		ID: id, SiteID: siteID, SessionID: sessionID, Provider: provider,
		State: domain.StateCreated, Action: "signup", Hostname: "app.example.com",
		Payload: []byte(`{"answer":"1"}`), PublicPayload: []byte(`{"q":"?"}`),
		MaxAttempts: 3, Difficulty: 0, RiskScore: 10, RiskBand: domain.BandMonitor,
		CreatedAt: created, ExpiresAt: created.Add(2 * time.Minute), UpdatedAt: created,
	}
}

func tokenFixture(id, chID, siteID, sessionID string, created time.Time) *domain.VerificationToken {
	return &domain.VerificationToken{
		ID: id, TokenHash: "thash_" + id, SiteID: siteID, ChallengeID: chID, SessionID: sessionID,
		Action: "signup", Hostname: "app.example.com", CreatedAt: created, ExpiresAt: created.Add(2 * time.Minute),
	}
}

func TestOpenPragmasParentDirsAndIdempotentMigration(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "deeper", "verity.db")
	s, err := Open(path, 4)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("db file not created: %v", err)
	}

	var journal string
	if err := s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
		t.Fatalf("pragma journal_mode: %v", err)
	}
	if journal != "wal" {
		t.Fatalf("journal_mode = %q, want wal", journal)
	}
	var fk, busy int
	if err := s.db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk); err != nil {
		t.Fatalf("pragma foreign_keys: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy); err != nil {
		t.Fatalf("pragma busy_timeout: %v", err)
	}
	if fk != 1 || busy != 5000 {
		t.Fatalf("foreign_keys=%d busy_timeout=%d, want 1 and 5000", fk, busy)
	}
	mustNoErr(t, s.Ping(ctx), "Ping")
	mustNoErr(t, s.Close(), "Close")

	// Reopen on the same file must be a no-op migration-wise.
	s2, err := Open(path, 2)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	var version int
	if err := s2.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations").Scan(&version); err != nil {
		t.Fatalf("schema_migrations: %v", err)
	}
	if version != 3 {
		t.Fatalf("schema_migrations rows = %d, want 3", version)
	}
	// Data survives reopen.
	createSiteFixture(t, s2, "site_1", "One")
	if _, err := s2.GetSite(ctx, "site_1"); err != nil {
		t.Fatalf("GetSite after reopen: %v", err)
	}
}

func TestOpenMemory(t *testing.T) {
	ctx := context.Background()
	for _, path := range []string{":memory:", "file::memory:"} {
		s, err := Open(path, 8)
		if err != nil {
			t.Fatalf("Open(%q): %v", path, err)
		}
		createSiteFixture(t, s, "site_mem", "Mem")
		if _, err := s.GetSite(ctx, "site_mem"); err != nil {
			t.Fatalf("GetSite(%q): %v", path, err)
		}
		mustNoErr(t, s.Close(), "Close")
	}
}

func TestSplitStatements(t *testing.T) {
	src := `-- leading comment
CREATE TABLE a (x TEXT DEFAULT 'a;b');
/* block ; comment */
INSERT INTO a VALUES('it''s; fine');;
INSERT INTO a VALUES("quoted;ident");
`
	got := splitStatements(src)
	if len(got) != 3 {
		t.Fatalf("got %d statements: %#v", len(got), got)
	}
	for i, st := range got {
		if st == "" {
			t.Fatalf("statement %d is empty: %#v", i, got)
		}
	}
	if got[0] != "CREATE TABLE a (x TEXT DEFAULT 'a;b')" {
		t.Fatalf("first statement = %q", got[0])
	}
}

func TestMeta(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	if _, err := s.GetMeta(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetMeta missing: err=%v, want ErrNotFound", err)
	}
	mustNoErr(t, s.SetMeta(ctx, "secret", "one"), "SetMeta")
	v, err := s.GetMeta(ctx, "secret")
	mustNoErr(t, err, "GetMeta")
	if v != "one" {
		t.Fatalf("meta = %q, want one", v)
	}
	mustNoErr(t, s.SetMeta(ctx, "secret", "two"), "SetMeta update")
	v, _ = s.GetMeta(ctx, "secret")
	if v != "two" {
		t.Fatalf("meta = %q, want two", v)
	}
}

func TestSitesAndKeysLifecycle(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	_, cfg, key := createSiteFixture(t, s, "site_a", "Alpha")

	// Conflicts.
	if err := s.CreateSite(ctx, &domain.Site{ID: "site_b", Name: "Alpha", CreatedAt: base, UpdatedAt: base}, cfg,
		&domain.SiteKey{ID: "k_b", PublicKey: "pub_b", SecretHash: "sec_b", CreatedAt: base}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("duplicate name err=%v, want ErrConflict", err)
	}
	if err := s.CreateSite(ctx, &domain.Site{ID: "site_c", Name: "Gamma", CreatedAt: base, UpdatedAt: base}, cfg,
		&domain.SiteKey{ID: "k_c", PublicKey: key.PublicKey, SecretHash: "sec_c", CreatedAt: base}); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("duplicate public key err=%v, want ErrConflict", err)
	}
	if _, err := s.GetSite(ctx, "site_b"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("rolled back site lookup err=%v, want ErrNotFound", err)
	}

	// Lookups by public key and secret hash.
	gotSite, gotCfg, err := s.FindSiteByPublicKey(ctx, key.PublicKey)
	mustNoErr(t, err, "FindSiteByPublicKey")
	if gotSite.ID != "site_a" || gotSite.Name != "Alpha" || !reflect.DeepEqual(*gotCfg, *cfg) {
		t.Fatalf("unexpected lookup: %+v %+v", gotSite, gotCfg)
	}
	secSite, err := s.FindSiteBySecretHash(ctx, key.SecretHash)
	mustNoErr(t, err, "FindSiteBySecretHash")
	if secSite.ID != "site_a" {
		t.Fatalf("secret hash resolved %q", secSite.ID)
	}
	if _, _, err := s.FindSiteByPublicKey(ctx, "pub_missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("unknown pubkey err=%v", err)
	}
	if _, err := s.FindSiteBySecretHash(ctx, "sec_missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("unknown secret err=%v", err)
	}

	// GetSiteWithConfig / GetSite.
	if _, _, err := s.GetSiteWithConfig(ctx, "site_a"); err != nil {
		t.Fatalf("GetSiteWithConfig: %v", err)
	}
	if _, err := s.GetSite(ctx, "nope"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetSite missing err=%v", err)
	}

	// Update name and config.
	newCfg := domain.DefaultSiteConfig()
	newCfg.Widget.Theme = "dark"
	newName := "Alpha Renamed"
	updated, err := s.UpdateSite(ctx, "site_a", &newName, &newCfg, base.Add(time.Hour))
	mustNoErr(t, err, "UpdateSite")
	if updated.Name != newName || !updated.UpdatedAt.Equal(base.Add(time.Hour)) || !updated.CreatedAt.Equal(base) {
		t.Fatalf("unexpected updated site: %+v", updated)
	}
	_, loadedCfg, err := s.GetSiteWithConfig(ctx, "site_a")
	mustNoErr(t, err, "GetSiteWithConfig")
	if loadedCfg.Widget.Theme != "dark" {
		t.Fatalf("config not updated: %+v", loadedCfg.Widget)
	}
	// Update config only (name nil) and name only (cfg nil).
	onlyCfg := domain.DefaultSiteConfig()
	onlyCfg.Widget.Theme = "light"
	_, err = s.UpdateSite(ctx, "site_a", nil, &onlyCfg, base.Add(2*time.Hour))
	mustNoErr(t, err, "UpdateSite config only")
	siteAfter, err := s.GetSite(ctx, "site_a")
	mustNoErr(t, err, "GetSite")
	if siteAfter.Name != newName {
		t.Fatalf("name changed unexpectedly: %q", siteAfter.Name)
	}
	name2 := "Alpha Light"
	_, err = s.UpdateSite(ctx, "site_a", &name2, nil, base.Add(3*time.Hour))
	mustNoErr(t, err, "UpdateSite name only")
	_, loadedCfg, _ = s.GetSiteWithConfig(ctx, "site_a")
	if loadedCfg.Widget.Theme != "light" {
		t.Fatalf("config changed unexpectedly: %+v", loadedCfg.Widget)
	}
	// Conflict on rename.
	_, _, _ = createSiteFixture(t, s, "site_other", "Other")
	dup := "Other"
	if _, err := s.UpdateSite(ctx, "site_a", &dup, nil, base); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("rename conflict err=%v, want ErrConflict", err)
	}
	if _, err := s.UpdateSite(ctx, "missing", &dup, nil, base); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("update missing err=%v, want ErrNotFound", err)
	}

	// ListSites ordering by created_at, name.
	later := &domain.Site{ID: "site_late", Name: "AAA Late", CreatedAt: base.Add(-time.Hour), UpdatedAt: base}
	mustNoErr(t, s.CreateSite(ctx, later, &onlyCfg,
		&domain.SiteKey{ID: "k_late", PublicKey: "pub_late", SecretHash: "sec_late", CreatedAt: base}), "CreateSite late")
	// Another site created at same time as site_a for name tie-break.
	mustNoErr(t, s.CreateSite(ctx, &domain.Site{ID: "site_z", Name: "Aardvark", CreatedAt: base, UpdatedAt: base}, &onlyCfg,
		&domain.SiteKey{ID: "k_z", PublicKey: "pub_z", SecretHash: "sec_z", CreatedAt: base}), "CreateSite z")
	sites, err := s.ListSites(ctx)
	mustNoErr(t, err, "ListSites")
	if len(sites) != 4 {
		t.Fatalf("ListSites len=%d", len(sites))
	}
	wantOrder := []string{"site_late", "site_z", "site_a", "site_other"}
	for i, want := range wantOrder {
		if sites[i].ID != want {
			t.Fatalf("ListSites[%d]=%s, want %s (all: %+v)", i, sites[i].ID, want, sites)
		}
	}

	// Rotation revokes all active keys and adds the new one.
	rotKey := &domain.SiteKey{ID: "key_rot", PublicKey: "pub_rot", SecretHash: "sec_rot", SiteID: "site_a", CreatedAt: base.Add(4 * time.Hour)}
	revoked, err := s.RotateKeys(ctx, "site_a", rotKey, base.Add(4*time.Hour))
	mustNoErr(t, err, "RotateKeys")
	if revoked != 1 {
		t.Fatalf("revoked=%d, want 1", revoked)
	}
	if _, _, err := s.FindSiteByPublicKey(ctx, key.PublicKey); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("old public key still resolves: %v", err)
	}
	if _, err := s.FindSiteBySecretHash(ctx, key.SecretHash); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("old secret hash still resolves: %v", err)
	}
	if _, _, err := s.FindSiteByPublicKey(ctx, "pub_rot"); err != nil {
		t.Fatalf("new public key does not resolve: %v", err)
	}
	if _, err := s.FindSiteBySecretHash(ctx, "sec_rot"); err != nil {
		t.Fatalf("new secret hash does not resolve: %v", err)
	}
	// Second rotation revokes 1 (only the active one).
	rotKey2 := &domain.SiteKey{ID: "key_rot2", PublicKey: "pub_rot2", SecretHash: "sec_rot2", SiteID: "site_a", CreatedAt: base.Add(5 * time.Hour)}
	revoked, err = s.RotateKeys(ctx, "site_a", rotKey2, base.Add(5*time.Hour))
	mustNoErr(t, err, "RotateKeys 2")
	if revoked != 1 {
		t.Fatalf("revoked=%d, want 1", revoked)
	}
	keys, err := s.ListKeys(ctx, "site_a")
	mustNoErr(t, err, "ListKeys")
	if len(keys) != 3 {
		t.Fatalf("ListKeys len=%d, want 3", len(keys))
	}
	active := 0
	for _, k := range keys {
		if k.RevokedAt == nil {
			active++
			if k.PublicKey != "pub_rot2" {
				t.Fatalf("active key is %q", k.PublicKey)
			}
		}
	}
	if active != 1 {
		t.Fatalf("active keys=%d, want 1", active)
	}
	if _, err := s.RotateKeys(ctx, "missing_site", rotKey2, base); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("rotate missing site err=%v, want ErrNotFound", err)
	}

	// Delete cascades sessions, challenges, tokens, keys, config, uploads but not built-ins.
	sess := createSessionFixture(t, s, "sess_a", "site_a", base)
	ch := challengeFixture("chl_a", "site_a", sess.ID, domain.ProviderArithmetic, base)
	mustNoErr(t, s.CreateChallenge(ctx, ch), "CreateChallenge")
	mustNoErr(t, s.MarkChallengeIssued(ctx, ch.ID, base), "MarkChallengeIssued")
	ok, err := s.BeginChallengeVerify(ctx, ch.ID, base.Add(time.Second))
	mustNoErr(t, err, "BeginChallengeVerify")
	if !ok {
		t.Fatal("BeginChallengeVerify returned false")
	}
	mustNoErr(t, s.CompleteChallengeVerify(ctx, ch, tokenFixture("tok_a", ch.ID, "site_a", sess.ID, base), base.Add(2*time.Second), 10), "CompleteChallengeVerify")
	uploadID := "ast_a"
	siteA := "site_a"
	mustNoErr(t, s.CreateAsset(ctx, &domain.Asset{ID: uploadID, SiteID: &siteA, Pack: "p", Category: "c", Label: "L", MIME: "image/png", Width: 10, Height: 10, SHA256: "sha_a", StorageKey: "k", CreatedAt: base}), "CreateAsset")
	_, err = s.SeedBuiltinAssets(ctx, []domain.Asset{{ID: "ast_builtin", Pack: "p", Category: "c", Label: "B", MIME: "image/png", Width: 10, Height: 10, SHA256: "sha_b", StorageKey: "kb", CreatedAt: base}})
	mustNoErr(t, err, "SeedBuiltinAssets")

	mustNoErr(t, s.DeleteSite(ctx, "site_a"), "DeleteSite")
	if err := s.DeleteSite(ctx, "site_a"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("second DeleteSite err=%v", err)
	}
	if _, err := s.GetSite(ctx, "site_a"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetSite after delete err=%v", err)
	}
	for tbl, count := range map[string]int{
		"sessions":            0,
		"challenges":          0,
		"verification_tokens": 0,
		"assets":              0, // only the builtin remains
	} {
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+tbl).Scan(&n); err != nil {
			t.Fatalf("count %s: %v", tbl, err)
		}
		if tbl == "assets" {
			if n != 1 {
				t.Fatalf("assets count=%d, want 1 builtin", n)
			}
			continue
		}
		if n != count {
			t.Fatalf("%s count=%d after cascade, want %d", tbl, n, count)
		}
	}
	for _, tbl := range []string{"site_keys", "site_configs"} {
		var n int
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+tbl+" WHERE site_id = 'site_a'").Scan(&n); err != nil {
			t.Fatalf("count %s: %v", tbl, err)
		}
		if n != 0 {
			t.Fatalf("%s for deleted site=%d, want 0", tbl, n)
		}
	}
	if _, err := s.GetAsset(ctx, "ast_builtin"); err != nil {
		t.Fatalf("builtin asset removed by cascade: %v", err)
	}
}
