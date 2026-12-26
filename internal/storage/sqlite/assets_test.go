package sqlite

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
)

func ptr(s string) *string { return &s }

func builtinAsset(id, pack, cat, label, sha string) domain.Asset {
	return domain.Asset{
		ID: id, Pack: pack, Category: cat, Label: label, MIME: "image/png",
		Width: 64, Height: 64, SizeBytes: 100, SHA256: sha, StorageKey: "builtin/" + id,
		License: "CC0", Provenance: "original", CreatedAt: base,
	}
}

func uploadAsset(id, site, pack, cat, label, sha string, created time.Time) *domain.Asset {
	return &domain.Asset{
		ID: id, SiteID: ptr(site), Pack: pack, Category: cat, Label: label, MIME: "image/jpeg",
		Width: 100, Height: 100, SizeBytes: 200, SHA256: sha, StorageKey: "uploads/" + id,
		License: "", Provenance: "", CreatedAt: created,
	}
}

func assetIDs(as []domain.Asset) []string {
	out := make([]string, len(as))
	for i, a := range as {
		out[i] = a.ID
	}
	return out
}

func TestAssetsSeedingAndConflicts(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSiteFixture(t, s, "site_b", "Beta")

	builtins := []domain.Asset{
		builtinAsset("b_animals_1", "pack1", "animals", "Cat", "sha_b1"),
		builtinAsset("b_animals_2", "pack1", "animals", "Dog", "sha_b2"),
		builtinAsset("b_food_1", "pack2", "food", "Apple", "sha_b3"),
	}
	n, err := s.SeedBuiltinAssets(ctx, builtins)
	mustNoErr(t, err, "SeedBuiltinAssets")
	if n != 3 {
		t.Fatalf("seeded=%d, want 3", n)
	}
	n, err = s.SeedBuiltinAssets(ctx, builtins)
	mustNoErr(t, err, "SeedBuiltinAssets again")
	if n != 0 {
		t.Fatalf("second seed=%d, want 0", n)
	}
	// Same sha as an existing builtin with a new ID is ignored by the owner+sha index.
	n, err = s.SeedBuiltinAssets(ctx, []domain.Asset{builtinAsset("b_dup", "pack1", "animals", "Cat2", "sha_b1")})
	mustNoErr(t, err, "SeedBuiltinAssets dup sha")
	if n != 0 {
		t.Fatalf("dup sha seed=%d, want 0", n)
	}
	// One new plus one existing.
	n, err = s.SeedBuiltinAssets(ctx, []domain.Asset{
		builtinAsset("b_animals_1", "pack1", "animals", "Cat", "sha_b1"),
		builtinAsset("b_new", "pack2", "nature", "Tree", "sha_b4"),
	})
	mustNoErr(t, err, "SeedBuiltinAssets mixed")
	if n != 1 {
		t.Fatalf("mixed seed=%d, want 1", n)
	}

	// Builtin scanned as Builtin with nil SiteID.
	b, err := s.GetAsset(ctx, "b_animals_1")
	mustNoErr(t, err, "GetAsset builtin")
	if !b.Builtin || b.SiteID != nil || b.Pack != "pack1" || b.Category != "animals" || b.Label != "Cat" ||
		b.SHA256 != "sha_b1" || b.StorageKey != "builtin/b_animals_1" || b.License != "CC0" || b.Provenance != "original" ||
		b.Width != 64 || b.Height != 64 || b.SizeBytes != 100 || !b.CreatedAt.Equal(base) {
		t.Fatalf("builtin asset: %+v", b)
	}
	if _, err := s.GetAsset(ctx, "missing"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetAsset missing err=%v", err)
	}

	// Uploads.
	a1 := uploadAsset("a1", "site_a", "mypack", "animals", "My Cat", "sha_u1", base.Add(time.Hour))
	mustNoErr(t, s.CreateAsset(ctx, a1), "CreateAsset a1")
	got, err := s.GetAsset(ctx, "a1")
	mustNoErr(t, err, "GetAsset a1")
	if got.Builtin || got.SiteID == nil || *got.SiteID != "site_a" || got.Label != "My Cat" || !got.CreatedAt.Equal(base.Add(time.Hour)) {
		t.Fatalf("uploaded asset: %+v", got)
	}
	// Duplicate (site_a, sha) conflicts even with a different ID.
	if err := s.CreateAsset(ctx, uploadAsset("a1_dup", "site_a", "mypack", "animals", "Again", "sha_u1", base)); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("dup site sha err=%v, want ErrConflict", err)
	}
	// Same sha for another site is allowed.
	mustNoErr(t, s.CreateAsset(ctx, uploadAsset("b1", "site_b", "mypack", "food", "Beta Cat", "sha_u1", base.Add(2*time.Hour))), "CreateAsset b1 same sha")
	// Same sha as a builtin for a site is allowed (different owner).
	mustNoErr(t, s.CreateAsset(ctx, uploadAsset("a2", "site_a", "mypack", "food", "Builtin copy", "sha_b1", base.Add(3*time.Hour))), "CreateAsset a2 builtin sha")
	// Duplicate ID conflicts.
	if err := s.CreateAsset(ctx, uploadAsset("a1", "site_b", "mypack", "food", "Other", "sha_other", base)); !errors.Is(err, storage.ErrConflict) {
		t.Fatalf("dup id err=%v, want ErrConflict", err)
	}

	cnt, err := s.CountSiteAssets(ctx, "site_a")
	mustNoErr(t, err, "CountSiteAssets")
	if cnt != 2 {
		t.Fatalf("CountSiteAssets site_a=%d, want 2", cnt)
	}
	cnt, _ = s.CountSiteAssets(ctx, "site_b")
	if cnt != 1 {
		t.Fatalf("CountSiteAssets site_b=%d, want 1", cnt)
	}

	// Delete ownership and built-in protection.
	if err := s.DeleteAsset(ctx, "a1", ""); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("delete with empty site err=%v", err)
	}
	if err := s.DeleteAsset(ctx, "a1", "site_b"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("delete wrong owner err=%v", err)
	}
	if err := s.DeleteAsset(ctx, "b_animals_1", "site_a"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("delete builtin err=%v", err)
	}
	if err := s.DeleteAsset(ctx, "missing", "site_a"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("delete missing err=%v", err)
	}
	if _, err := s.GetAsset(ctx, "a1"); err != nil {
		t.Fatalf("asset deleted by failed ownership delete: %v", err)
	}
	mustNoErr(t, s.DeleteAsset(ctx, "a1", "site_a"), "DeleteAsset a1")
	if _, err := s.GetAsset(ctx, "a1"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("GetAsset after delete err=%v", err)
	}
	if _, err := s.GetAsset(ctx, "b_animals_1"); err != nil {
		t.Fatalf("builtin gone: %v", err)
	}
}

func TestListAssetsFiltersOrderAndPagination(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSiteFixture(t, s, "site_b", "Beta")

	builtins := []domain.Asset{
		builtinAsset("b_food_apple", "pack2", "food", "Apple", "sha1"),
		builtinAsset("b_animals_cat", "pack1", "animals", "Cat", "sha2"),
		builtinAsset("b_animals_dog", "pack1", "animals", "Dog", "sha3"),
		builtinAsset("b_food_banana", "pack2", "food", "Banana", "sha4"),
	}
	_, err := s.SeedBuiltinAssets(ctx, builtins)
	mustNoErr(t, err, "SeedBuiltinAssets")

	// Site_a uploads: two with different created_at and labels.
	mustNoErr(t, s.CreateAsset(ctx, uploadAsset("a_old", "site_a", "sitepack", "animals", "Zebra upload", "sha_a1", base.Add(time.Hour))), "CreateAsset a_old")
	mustNoErr(t, s.CreateAsset(ctx, uploadAsset("a_new", "site_a", "sitepack", "food", "100% Apple_Pie", "sha_a2", base.Add(2*time.Hour))), "CreateAsset a_new")
	mustNoErr(t, s.CreateAsset(ctx, uploadAsset("b_only", "site_b", "sitepack", "animals", "Beta Animal", "sha_b1", base.Add(3*time.Hour))), "CreateAsset b_only")

	get := func(f storage.AssetFilter) ([]string, int) {
		t.Helper()
		as, total, err := s.ListAssets(ctx, f)
		mustNoErr(t, err, "ListAssets")
		return assetIDs(as), total
	}

	// Scope builtin with site filter still returns only builtins.
	ids, total := get(storage.AssetFilter{SiteID: "site_a", Scope: "builtin"})
	wantBuiltinOrder := []string{"b_animals_cat", "b_animals_dog", "b_food_apple", "b_food_banana"} // pack, category, label
	if !reflect.DeepEqual(ids, wantBuiltinOrder) || total != 4 {
		t.Fatalf("builtin scope: ids=%v total=%d", ids, total)
	}

	// Scope site requires SiteID.
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Scope: "site"})
	if !reflect.DeepEqual(ids, []string{"a_new", "a_old"}) || total != 2 {
		t.Fatalf("site scope: ids=%v total=%d", ids, total)
	}
	ids, total = get(storage.AssetFilter{Scope: "site"})
	if len(ids) != 0 || total != 0 {
		t.Fatalf("site scope empty site: ids=%v total=%d", ids, total)
	}

	// Scope all with site: uploads first (created_at DESC), then builtins.
	ids, total = get(storage.AssetFilter{SiteID: "site_a"})
	wantAll := []string{"a_new", "a_old", "b_animals_cat", "b_animals_dog", "b_food_apple", "b_food_banana"}
	if !reflect.DeepEqual(ids, wantAll) || total != 6 {
		t.Fatalf("all scope site_a: ids=%v total=%d", ids, total)
	}
	// scope "all" explicit, empty SiteID → everything.
	ids, total = get(storage.AssetFilter{Scope: "all"})
	if len(ids) != 7 || total != 7 {
		t.Fatalf("all scope all sites: len=%d total=%d", len(ids), total)
	}

	// Category filter.
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Category: "animals"})
	if !reflect.DeepEqual(ids, []string{"a_old", "b_animals_cat", "b_animals_dog"}) || total != 3 {
		t.Fatalf("category filter: ids=%v total=%d", ids, total)
	}

	// Query: case-insensitive substring on label, pack or category.
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Query: "CAT"})
	if !reflect.DeepEqual(ids, []string{"b_animals_cat"}) || total != 1 {
		t.Fatalf("query label: ids=%v total=%d", ids, total)
	}
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Query: "ANIMALS"})
	if total != 3 || len(ids) != 3 {
		t.Fatalf("query category: ids=%v total=%d", ids, total)
	}
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Query: "SITEPACK"})
	// pack matches both uploads for site_a, but scope all + site_a excludes b_only.
	if !reflect.DeepEqual(ids, []string{"a_new", "a_old"}) || total != 2 {
		t.Fatalf("query pack: ids=%v total=%d", ids, total)
	}
	// Literal % and _ are not wildcards.
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Query: "100%"})
	if !reflect.DeepEqual(ids, []string{"a_new"}) || total != 1 {
		t.Fatalf("query literal percent: ids=%v total=%d", ids, total)
	}
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Query: "_"})
	if !reflect.DeepEqual(ids, []string{"a_new"}) || total != 1 {
		t.Fatalf("query literal underscore: ids=%v total=%d", ids, total)
	}
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Query: "no-such-thing"})
	if len(ids) != 0 || total != 0 {
		t.Fatalf("query miss: ids=%v total=%d", ids, total)
	}

	// Pagination: total ignores limit/offset; limit defaults and clamps.
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Limit: 2, Offset: 1})
	if !reflect.DeepEqual(ids, []string{"a_old", "b_animals_cat"}) || total != 6 {
		t.Fatalf("pagination: ids=%v total=%d", ids, total)
	}
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Limit: 2, Offset: 100})
	if len(ids) != 0 || total != 6 {
		t.Fatalf("pagination past end: ids=%v total=%d", ids, total)
	}
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Limit: 9999})
	if len(ids) != 6 || total != 6 {
		t.Fatalf("limit clamp: len=%d total=%d", len(ids), total)
	}
	ids, total = get(storage.AssetFilter{SiteID: "site_a", Limit: -5, Offset: -3})
	if len(ids) != 6 || total != 6 {
		t.Fatalf("negative limit/offset: len=%d total=%d", len(ids), total)
	}
}

func TestPickAssetsAndCategories(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	createSiteFixture(t, s, "site_a", "Alpha")
	createSiteFixture(t, s, "site_b", "Beta")

	builtins := []domain.Asset{
		builtinAsset("b_animals_1", "p1", "animals", "Cat", "sha1"),
		builtinAsset("b_animals_2", "p1", "animals", "Dog", "sha2"),
		builtinAsset("b_food_1", "p1", "food", "Apple", "sha3"),
		builtinAsset("b_empty_cat", "p1", "", "NoCategory", "sha4"),
	}
	_, err := s.SeedBuiltinAssets(ctx, builtins)
	mustNoErr(t, err, "SeedBuiltinAssets")

	// site_a has 3 animal uploads; site_b has none.
	mustNoErr(t, s.CreateAsset(ctx, uploadAsset("u1", "site_a", "sp", "animals", "A1", "sha_u1", base)), "u1")
	mustNoErr(t, s.CreateAsset(ctx, uploadAsset("u2", "site_a", "sp", "animals", "A2", "sha_u2", base)), "u2")
	mustNoErr(t, s.CreateAsset(ctx, uploadAsset("u3", "site_a", "sp", "animals", "A3", "sha_u3", base)), "u3")

	// limit <= 0 returns nil.
	got, err := s.PickAssets(ctx, "site_a", nil, nil, 0)
	mustNoErr(t, err, "PickAssets limit 0")
	if got != nil {
		t.Fatalf("PickAssets limit 0 returned %v", got)
	}
	got, err = s.PickAssets(ctx, "site_a", nil, nil, -1)
	mustNoErr(t, err, "PickAssets limit -1")
	if got != nil {
		t.Fatalf("PickAssets limit -1 returned %v", got)
	}

	// Site uploads preferred when >= limit.
	for i := 0; i < 10; i++ {
		got, err = s.PickAssets(ctx, "site_a", []string{"animals"}, nil, 2)
		mustNoErr(t, err, "PickAssets prefer")
		if len(got) != 2 {
			t.Fatalf("len=%d, want 2", len(got))
		}
		for _, a := range got {
			if a.SiteID == nil || *a.SiteID != "site_a" || a.Category != "animals" {
				t.Fatalf("expected site upload, got %+v", a)
			}
		}
	}

	// Fewer uploads than limit → fallback to builtins (order puts uploads first).
	got, err = s.PickAssets(ctx, "site_a", []string{"animals"}, nil, 10)
	mustNoErr(t, err, "PickAssets fallback")
	if len(got) != 5 {
		t.Fatalf("len=%d, want 5", len(got))
	}
	builtinCount := 0
	for i, a := range got {
		if a.Category != "animals" {
			t.Fatalf("wrong category: %+v", a)
		}
		if a.Builtin {
			builtinCount++
		} else if i >= 3 {
			t.Fatalf("site upload after builtin at index %d: %v", i, assetIDs(got))
		}
	}
	if builtinCount != 2 {
		t.Fatalf("builtinCount=%d, want 2", builtinCount)
	}

	// site_b has no uploads → only builtins.
	got, err = s.PickAssets(ctx, "site_b", []string{"animals"}, nil, 10)
	mustNoErr(t, err, "PickAssets site_b")
	if len(got) != 2 {
		t.Fatalf("site_b animals len=%d, want 2", len(got))
	}
	for _, a := range got {
		if !a.Builtin {
			t.Fatalf("expected builtin: %+v", a)
		}
	}
	// Multiple categories and no category filter.
	got, _ = s.PickAssets(ctx, "site_b", []string{"food", "animals"}, nil, 10)
	if len(got) != 3 {
		t.Fatalf("multi-category len=%d, want 3", len(got))
	}
	got, _ = s.PickAssets(ctx, "site_b", nil, nil, 100)
	if len(got) != 4 {
		t.Fatalf("no category filter len=%d, want 4", len(got))
	}
	// Unknown category.
	got, _ = s.PickAssets(ctx, "site_b", []string{"vehicles"}, nil, 5)
	if len(got) != 0 {
		t.Fatalf("unknown category len=%d, want 0", len(got))
	}

	// Categories sorted distinct, non-empty, available to the site.
	cats, err := s.AssetCategories(ctx, "site_a", nil)
	mustNoErr(t, err, "AssetCategories site_a")
	if !reflect.DeepEqual(cats, []string{"animals", "food"}) {
		t.Fatalf("categories site_a = %v", cats)
	}
	cats, err = s.AssetCategories(ctx, "site_b", nil)
	mustNoErr(t, err, "AssetCategories site_b")
	if !reflect.DeepEqual(cats, []string{"animals", "food"}) {
		t.Fatalf("categories site_b = %v", cats)
	}
	// A site upload with a new category adds it only for that site.
	mustNoErr(t, s.CreateAsset(ctx, uploadAsset("u4", "site_a", "sp", "vehicles", "Car", "sha_u4", base)), "u4")
	cats, _ = s.AssetCategories(ctx, "site_a", nil)
	if !reflect.DeepEqual(cats, []string{"animals", "food", "vehicles"}) {
		t.Fatalf("categories site_a after upload = %v", cats)
	}
	cats, _ = s.AssetCategories(ctx, "site_b", nil)
	if !reflect.DeepEqual(cats, []string{"animals", "food"}) {
		t.Fatalf("categories site_b after upload = %v", cats)
	}

	// Asset pack filter: builtins are pack p1, site_a uploads are pack sp.
	got, err = s.PickAssets(ctx, "site_a", []string{"animals"}, []string{"sp"}, 10)
	mustNoErr(t, err, "PickAssets pack sp")
	if len(got) != 3 {
		t.Fatalf("pack sp animals len=%d, want 3", len(got))
	}
	for _, a := range got {
		if a.Pack != "sp" || a.SiteID == nil {
			t.Fatalf("expected site_a pack sp upload, got %+v", a)
		}
	}
	got, err = s.PickAssets(ctx, "site_b", []string{"animals"}, []string{"p1"}, 10)
	mustNoErr(t, err, "PickAssets pack p1")
	if len(got) != 2 {
		t.Fatalf("pack p1 animals len=%d, want 2", len(got))
	}
	for _, a := range got {
		if a.Pack != "p1" || !a.Builtin {
			t.Fatalf("expected builtin pack p1, got %+v", a)
		}
	}
	got, err = s.PickAssets(ctx, "site_a", nil, []string{"sp"}, 10)
	mustNoErr(t, err, "PickAssets pack sp all categories")
	if len(got) != 4 {
		t.Fatalf("pack sp all categories len=%d, want 4", len(got))
	}
	got, _ = s.PickAssets(ctx, "site_a", nil, []string{"unknown"}, 10)
	if len(got) != 0 {
		t.Fatalf("unknown pack returned %d assets", len(got))
	}

	// Categories restricted to packs.
	cats, err = s.AssetCategories(ctx, "site_a", []string{"p1"})
	mustNoErr(t, err, "AssetCategories pack p1")
	if !reflect.DeepEqual(cats, []string{"animals", "food"}) {
		t.Fatalf("categories pack p1 = %v", cats)
	}
	cats, _ = s.AssetCategories(ctx, "site_a", []string{"sp"})
	if !reflect.DeepEqual(cats, []string{"animals", "vehicles"}) {
		t.Fatalf("categories pack sp = %v", cats)
	}
	cats, _ = s.AssetCategories(ctx, "site_b", []string{"sp"})
	if len(cats) != 0 {
		t.Fatalf("site_b has no pack sp assets, got %v", cats)
	}

	// Available packs, sorted.
	packs, err := s.AssetPacks(ctx, "site_a")
	mustNoErr(t, err, "AssetPacks site_a")
	if !reflect.DeepEqual(packs, []string{"p1", "sp"}) {
		t.Fatalf("packs site_a = %v", packs)
	}
	packs, _ = s.AssetPacks(ctx, "site_b")
	if !reflect.DeepEqual(packs, []string{"p1"}) {
		t.Fatalf("packs site_b = %v", packs)
	}
}
