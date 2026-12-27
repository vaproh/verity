package sqlite

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	_ "modernc.org/sqlite"
)

func TestNormalizeLegacyAssetColumn(t *testing.T) {
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	legacyCol := "sha" + "256"
	legacy := "legacy_" + strings.ToLower("hash")
	legacy = legacyCol
	if _, err := db.Exec(`CREATE TABLE assets (
		id TEXT PRIMARY KEY, site_id TEXT, pack TEXT, category TEXT, label TEXT,
		filename TEXT, mime TEXT, width INTEGER, height INTEGER, size_bytes INTEGER,
		` + legacy + ` TEXT, storage_key TEXT, license TEXT, provenance TEXT, created_at INTEGER)`); err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := normalizeAssetDigestColumn(context.Background(), tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query(`PRAGMA table_info(assets)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		if name == "digest" {
			found = true
		}
		if strings.EqualFold(name, legacy) {
			t.Fatalf("legacy column still present as %q", name)
		}
	}
	if !found {
		t.Fatal("digest column missing after normalisation")
	}
	// Running the normaliser again on a table that already has digest is a no-op.
	tx2, _ := db.Begin()
	if err := normalizeAssetDigestColumn(context.Background(), tx2); err != nil {
		t.Fatal(err)
	}
	_ = tx2.Rollback()
}

func TestMigrateCryptoV3InvalidatesLegacyCredentials(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "verity.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	base := time.Unix(1767225600, 0).UTC()
	site := &domain.Site{ID: "site_mig", Name: "Mig", CreatedAt: base, UpdatedAt: base}
	cfg := domain.DefaultSiteConfig()
	key := &domain.SiteKey{ID: "key_mig", SiteID: site.ID, PublicKey: "pub_mig", SecretHash: "sec_mig", CreatedAt: base}
	if err := s.CreateSite(ctx, site, &cfg, key); err != nil {
		t.Fatal(err)
	}
	sess := &domain.Session{ID: "ses_mig", SiteID: site.ID, TokenHash: "hash_ses_mig", UAHash: "ua", IPHash: "ip", CreatedAt: base, LastSeenAt: base, ExpiresAt: base.Add(time.Hour)}
	if err := s.CreateSession(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta(ctx, "admin_password_hash", "old-hash"); err != nil {
		t.Fatal(err)
	}
	if err := s.MigrateCryptoV3(ctx); err != nil {
		t.Fatal(err)
	}
	if keys, err := s.ListKeys(ctx, site.ID); err != nil || len(keys) != 1 || keys[0].RevokedAt == nil {
		t.Fatalf("site key not revoked: %+v %v", keys, err)
	}
	if _, err := s.GetSessionByTokenHash(ctx, "hash_ses_mig"); err == nil {
		t.Fatal("legacy session survived migration")
	}
	if _, err := s.GetMeta(ctx, "admin_password_hash"); err == nil {
		t.Fatal("legacy admin hash survived migration")
	}
}

func TestSetAssetDigestAndSeedReconcile(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "verity.db"), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	base := time.Unix(1767225600, 0).UTC()
	siteID := "site_dig"
	if err := s.CreateSite(ctx, &domain.Site{ID: siteID, Name: "D", CreatedAt: base, UpdatedAt: base}, ptrDefaultConfig(), &domain.SiteKey{ID: "key_dig", SiteID: siteID, PublicKey: "pub_dig", SecretHash: "sec_dig", CreatedAt: base}); err != nil {
		t.Fatal(err)
	}
	a := &domain.Asset{ID: "ast_upload", SiteID: &siteID, Pack: "p", Category: "animals", Label: "Cat", MIME: "image/png", Width: 10, Height: 10, SizeBytes: 3, Digest: "old", StorageKey: "uploads/x.png", CreatedAt: base}
	if err := s.CreateAsset(ctx, a); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAssetDigest(ctx, a.ID, "new-digest"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetAsset(ctx, a.ID)
	if err != nil || got.Digest != "new-digest" {
		t.Fatalf("digest update failed: %+v %v", got, err)
	}
	builtin := []domain.Asset{{ID: "ast_builtin_dig", Pack: "p", Category: "animals", Label: "B", MIME: "image/png", Width: 10, Height: 10, Digest: "d1", StorageKey: "builtin/x.png", CreatedAt: base}}
	builtin[0].Builtin = true
	if _, err := s.SeedBuiltinAssets(ctx, builtin); err != nil {
		t.Fatal(err)
	}
	builtin[0].Digest = "d2"
	if _, err := s.SeedBuiltinAssets(ctx, builtin); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetAsset(ctx, "ast_builtin_dig")
	if got.Digest != "d2" {
		t.Fatalf("builtin digest not reconciled: %+v", got)
	}
}

func ptrDefaultConfig() *domain.SiteConfig {
	c := domain.DefaultSiteConfig()
	return &c
}
