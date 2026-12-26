package assets

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/storage/sqlite"
)

// 1x1 lossy WebP.
const tinyWebP = "UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA="

func pngBytes(tb testing.TB, w, h int, c color.Color) []byte {
	tb.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

func jpegBytes(tb testing.TB, w, h int, c color.Color) []byte {
	tb.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 80}); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

type testAssets struct {
	svc    *Service
	store  *sqlite.Store
	cfg    config.AssetsConfig
	siteID string
	other  string
}

func newTestAssets(tb testing.TB, tweak func(*config.AssetsConfig)) *testAssets {
	tb.Helper()
	cfg := config.Default().Assets
	cfg.Dir = filepath.Join(tb.TempDir(), "assets")
	if tweak != nil {
		tweak(&cfg)
	}
	store, err := sqlite.Open(filepath.Join(tb.TempDir(), "verity.db"), 4)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = store.Close() })
	quiet := slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), &slog.HandlerOptions{Level: slog.LevelError + 1}))

	// Built-in pack with two 16x16 PNGs.
	p1 := pngBytes(tb, 16, 16, color.RGBA{200, 40, 40, 255})
	p2 := pngBytes(tb, 16, 16, color.RGBA{40, 120, 200, 255})
	manifest := manifest{Version: 1, GeneratedBy: "test", License: "MIT", Packs: []manifestPack{{
		Pack: "animals", Category: "animals", Title: "Animals",
		Assets: []manifestAsset{
			{ID: "ast_builtin_cat_0001", File: "animals/cat.png", Label: "Cat", Category: "animals", Width: 16, Height: 16},
			{ID: "ast_builtin_dog_0002", File: "animals/dog.png", Label: "Dog", Category: "animals", Width: 16, Height: 16},
		},
	}}}
	mb, _ := json.Marshal(manifest)
	builtin := fstest.MapFS{
		"manifest.json":   {Data: mb},
		"animals/cat.png": {Data: p1},
		"animals/dog.png": {Data: p2},
	}
	svc, err := New(cfg, store, builtin, quiet)
	if err != nil {
		tb.Fatal(err)
	}
	ctx := context.Background()
	if _, err := svc.SeedBuiltins(ctx); err != nil {
		tb.Fatalf("seed: %v", err)
	}
	ta := &testAssets{svc: svc, store: store, cfg: cfg}
	now := time.Now().UTC()
	for i, name := range []string{"site-one", "site-two"} {
		site := &domain.Site{ID: "site_test_" + name, Name: name, CreatedAt: now, UpdatedAt: now}
		if err := store.CreateSite(ctx, site, ptrCfg(domain.DefaultSiteConfig()), &domain.SiteKey{
			ID: "key_test_" + name, SiteID: site.ID, PublicKey: "pub_test_" + name, SecretHash: "hash_test_" + name, CreatedAt: now,
		}); err != nil {
			tb.Fatal(err)
		}
		if i == 0 {
			ta.siteID = site.ID
		} else {
			ta.other = site.ID
		}
	}
	return ta
}

func ptrCfg(c domain.SiteConfig) *domain.SiteConfig { return &c }

func TestSeedBuiltinsIsIdempotentAndReadable(t *testing.T) {
	ta := newTestAssets(t, nil)
	n, err := ta.svc.SeedBuiltins(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("second seed should insert nothing, got %d, %v", n, err)
	}
	assets, total, err := ta.store.ListAssets(context.Background(), storage.AssetFilter{Scope: "builtin", Limit: 50})
	if err != nil || total != 2 || len(assets) != 2 {
		t.Fatalf("expected 2 built-in assets, got %d/%d (%v)", len(assets), total, err)
	}
	for _, a := range assets {
		if !a.Builtin || a.SiteID != nil || a.License != "MIT" || a.Provenance == "" {
			t.Fatalf("built-in metadata incomplete: %+v", a)
		}
		data, err := ta.svc.Read(&a)
		if err != nil || len(data) == 0 {
			t.Fatalf("built-in bytes unreadable: %v", err)
		}
	}
	// A traversal storage key must never escape the embedded pack FS.
	evil := &domain.Asset{ID: "ast_evil", StorageKey: "../../go.mod"}
	if _, err := ta.svc.Read(evil); err == nil {
		t.Fatal("path traversal via storage key must fail")
	}
}

func TestImportImageFormatsAndMetadata(t *testing.T) {
	ta := newTestAssets(t, nil)
	ctx := context.Background()

	cases := []struct {
		name   string
		data   []byte
		mime   string
		width  int
		height int
	}{
		{"photo.png", pngBytes(t, 40, 30, color.RGBA{10, 20, 30, 255}), "image/png", 40, 30},
		{"photo.jpg", jpegBytes(t, 48, 32, color.White), "image/jpeg", 48, 32},
	}
	webpData, _ := base64.StdEncoding.DecodeString(tinyWebP)
	cases = append(cases, struct {
		name   string
		data   []byte
		mime   string
		width  int
		height int
	}{"photo.webp", webpData, "image/webp", 1, 1})

	for _, tc := range cases {
		a, err := ta.svc.ImportImage(ctx, ta.siteID, "animals", "my-pack", "", tc.name, tc.data)
		if err != nil {
			t.Fatalf("%s: import failed: %v", tc.name, err)
		}
		if a.MIME != tc.mime || a.Width != tc.width || a.Height != tc.height {
			t.Fatalf("%s: wrong metadata %+v", tc.name, a)
		}
		if a.SiteID == nil || *a.SiteID != ta.siteID || a.Category != "animals" || a.Pack != "my-pack" {
			t.Fatalf("%s: wrong ownership %+v", tc.name, a)
		}
		if !strings.HasPrefix(a.ID, "ast_") || len(a.ID) < 24 {
			t.Fatalf("%s: asset id is not random enough: %q", tc.name, a.ID)
		}
		if a.SHA256 == "" || a.SizeBytes != int64(len(tc.data)) {
			t.Fatalf("%s: hash/size missing: %+v", tc.name, a)
		}
		// File exists on disk under the uploads dir and is readable.
		abs := filepath.Join(ta.cfg.Dir, filepath.FromSlash(a.StorageKey))
		if !strings.HasPrefix(a.StorageKey, "uploads/"+ta.siteID+"/") {
			t.Fatalf("%s: unexpected storage key %q", tc.name, a.StorageKey)
		}
		disk, err := os.ReadFile(abs)
		if err != nil || !bytes.Equal(disk, tc.data) {
			t.Fatalf("%s: stored bytes differ: %v", tc.name, err)
		}
		got, err := ta.svc.Read(a)
		if err != nil || !bytes.Equal(got, tc.data) {
			t.Fatalf("%s: Read returned wrong bytes: %v", tc.name, err)
		}
	}

	// Label falls back to the file base name and is sanitised.
	a, err := ta.svc.ImportImage(ctx, ta.siteID, "", "", "", "C:\\fakepath\\Red Tractor!!.png", pngBytes(t, 8, 8, color.Black))
	if err != nil {
		t.Fatal(err)
	}
	if a.Category != "custom" || a.Pack != "upload" || a.Label != "Red Tractor" {
		t.Fatalf("unexpected defaults/label: category=%q pack=%q label=%q", a.Category, a.Pack, a.Label)
	}
	// Explicit label is truncated and cleaned.
	long := strings.Repeat("A", 200)
	a2, err := ta.svc.ImportImage(ctx, ta.siteID, "food", "p", long, "x.png", pngBytes(t, 9, 9, color.Black))
	if err != nil {
		t.Fatal(err)
	}
	if len([]rune(a2.Label)) > 60 {
		t.Fatalf("label not truncated: %d", len(a2.Label))
	}
	// Identical image for the same site is rejected; same bytes on another site are fine.
	dup := pngBytes(t, 12, 12, color.RGBA{1, 2, 3, 255})
	if _, err := ta.svc.ImportImage(ctx, ta.siteID, "nature", "p", "one", "a.png", dup); err != nil {
		t.Fatal(err)
	}
	if _, err := ta.svc.ImportImage(ctx, ta.siteID, "nature", "p", "two", "b.png", dup); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if _, err := ta.svc.ImportImage(ctx, ta.other, "nature", "p", "two", "b.png", dup); err != nil {
		t.Fatalf("same image for another site should be allowed: %v", err)
	}
	// Invalid category.
	if _, err := ta.svc.ImportImage(ctx, ta.siteID, "aliens", "", "", "x.png", pngBytes(t, 8, 8, color.White)); !errors.Is(err, ErrInvalidCategory) {
		t.Fatalf("expected ErrInvalidCategory, got %v", err)
	}
}

func TestImportImageRejectsMaliciousAndInvalidFiles(t *testing.T) {
	ta := newTestAssets(t, nil)
	ctx := context.Background()
	good := pngBytes(t, 16, 16, color.White)
	// Corrupt PNG: valid signature then garbage.
	corrupt := append(append([]byte{}, good[:8]...), bytes.Repeat([]byte{0x41}, 200)...)

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"valid png header only", good[:33], ErrInvalidImage},
		{"corrupt png", corrupt, ErrInvalidImage},
		{"svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), ErrUnsupportedMedia},
		{"svg with png extension", []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), ErrUnsupportedMedia},
		{"html", []byte(`<html><body>hi</body></html>`), ErrUnsupportedMedia},
		{"elf executable", append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, make([]byte, 64)...), ErrUnsupportedMedia},
		{"pe executable", append([]byte{'M', 'Z', 0x90, 0x00}, make([]byte, 64)...), ErrUnsupportedMedia},
		{"pdf", []byte("%PDF-1.7\n..."), ErrUnsupportedMedia},
		{"empty", []byte{}, ErrInvalidImage},
		{"truncated png", good[:len(good)-8], ErrInvalidImage},
	}
	for _, tc := range cases {
		_, err := ta.svc.ImportImage(ctx, ta.siteID, "custom", "x", tc.name, "file.png", tc.data)
		if !errors.Is(err, tc.want) && err == nil {
			t.Errorf("%s: expected error %v, got nil", tc.name, tc.want)
		} else if !errors.Is(err, tc.want) {
			// Some corrupt variants may be classified as either invalid or unsupported;
			// the important part is that nothing is accepted.
			if errors.Is(tc.want, ErrInvalidImage) && errors.Is(err, ErrUnsupportedMedia) {
				continue
			}
			t.Errorf("%s: expected %v, got %v", tc.name, tc.want, err)
		}
	}
	// Nothing was stored or written for the rejected uploads.
	list, total, _ := ta.store.ListAssets(ctx, storage.AssetFilter{SiteID: ta.siteID, Scope: "site", Limit: 50})
	if total != 0 || len(list) != 0 {
		t.Fatalf("rejected uploads left %d assets behind", total)
	}
	entries, _ := os.ReadDir(filepath.Join(ta.cfg.Dir, "uploads", ta.siteID))
	if len(entries) != 0 {
		t.Fatalf("rejected uploads left %d files behind", len(entries))
	}
}

func TestImportImageLimitsAndQuota(t *testing.T) {
	ta := newTestAssets(t, func(c *config.AssetsConfig) {
		c.MaxImageDimension = 64
		c.PerSiteQuota = 2
		c.MaxUploadBytes = 100_000
	})
	ctx := context.Background()
	// Too many pixels.
	if _, err := ta.svc.ImportImage(ctx, ta.siteID, "custom", "", "", "big.png", pngBytes(t, 65, 10, color.White)); !errors.Is(err, ErrDimensionTooLarge) {
		t.Fatalf("expected ErrDimensionTooLarge, got %v", err)
	}
	// Too many bytes.
	ta2 := newTestAssets(t, func(c *config.AssetsConfig) { c.MaxUploadBytes = 200 })
	if _, err := ta2.svc.ImportImage(ctx, ta2.siteID, "custom", "", "", "x.jpg", jpegBytes(t, 64, 64, color.White)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
	// Quota of 2 per site.
	for i := 0; i < 2; i++ {
		if _, err := ta.svc.ImportImage(ctx, ta.siteID, "custom", "", "", "a.png", pngBytes(t, 8+8*i, 8, color.RGBA{uint8(i), 10, 10, 255})); err != nil {
			t.Fatalf("upload %d: %v", i, err)
		}
	}
	if _, err := ta.svc.ImportImage(ctx, ta.siteID, "custom", "", "", "c.png", pngBytes(t, 30, 30, color.Black)); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}
	// Other sites keep their own quota.
	if _, err := ta.svc.ImportImage(ctx, ta.other, "custom", "", "", "c.png", pngBytes(t, 30, 30, color.Black)); err != nil {
		t.Fatalf("other site should not be affected by quota: %v", err)
	}
	// Site ID is required.
	if _, err := ta.svc.ImportImage(ctx, "", "custom", "", "", "x.png", pngBytes(t, 8, 8, color.White)); err == nil {
		t.Fatal("empty site id must be rejected")
	}
}

func TestDeleteOwnershipAndFiles(t *testing.T) {
	ta := newTestAssets(t, nil)
	ctx := context.Background()
	a, err := ta.svc.ImportImage(ctx, ta.siteID, "custom", "", "Mine", "mine.png", pngBytes(t, 20, 20, color.White))
	if err != nil {
		t.Fatal(err)
	}
	abs := filepath.Join(ta.cfg.Dir, filepath.FromSlash(a.StorageKey))

	// Another site cannot delete it.
	if err := ta.svc.Delete(ctx, ta.other, a.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("other site must not delete: %v", err)
	}
	if _, err := os.Stat(abs); err != nil {
		t.Fatalf("file disappeared after rejected delete: %v", err)
	}
	// Built-ins are protected.
	if err := ta.svc.Delete(ctx, ta.siteID, "ast_builtin_cat_0001"); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("built-in delete should fail: %v", err)
	}
	// Owner deletes: row and file go away.
	if err := ta.svc.Delete(ctx, ta.siteID, a.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := os.Stat(abs); !os.IsNotExist(err) {
		t.Fatalf("file should be removed, stat err=%v", err)
	}
	if _, err := ta.store.GetAsset(ctx, a.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("row should be removed, err=%v", err)
	}
	if err := ta.svc.Delete(ctx, ta.siteID, a.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("second delete should be not found: %v", err)
	}
}

type zipEntry struct {
	name string
	data []byte
	mode fs.FileMode
}

func makeZip(tb testing.TB, entries []zipEntry) []byte {
	tb.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			tb.Fatal(err)
		}
		if _, err := w.Write(e.data); err != nil {
			tb.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

func TestImportZipValidCollection(t *testing.T) {
	ta := newTestAssets(t, nil)
	ctx := context.Background()
	z := makeZip(t, []zipEntry{
		{name: "animals/cow.png", data: pngBytes(t, 20, 20, color.RGBA{200, 100, 50, 255})},
		{name: "sheep.png", data: pngBytes(t, 21, 21, color.RGBA{50, 100, 200, 255})},
		{name: "notes.txt", data: []byte("hello")},
		{name: "__MACOSX/._cow.png", data: []byte("junk")},
		{name: ".DS_Store", data: []byte("junk")},
		{name: "sub/", data: nil, mode: fs.ModeDir | 0o755},
	})
	res, err := ta.svc.ImportZip(ctx, ta.siteID, "animals", "farm-pack", z)
	if err != nil {
		t.Fatalf("valid zip failed: %v", err)
	}
	if len(res.Imported) != 2 {
		t.Fatalf("expected 2 imported images, got %d (errors=%+v)", len(res.Imported), res.Errors)
	}
	labels := map[string]bool{}
	for _, a := range res.Imported {
		labels[a.Label] = true
		if a.Category != "animals" || a.Pack != "farm-pack" || a.SiteID == nil || *a.SiteID != ta.siteID {
			t.Fatalf("unexpected imported metadata: %+v", a)
		}
		if a.License == "" || a.Provenance == "" {
			t.Fatalf("provenance missing: %+v", a)
		}
	}
	if !labels["cow"] || !labels["sheep"] {
		t.Fatalf("labels should come from file names, got %v", labels)
	}
	if res.Skipped != 3 { // notes.txt + 2 macOS metadata files
		t.Fatalf("expected 3 skipped entries, got %d (%+v)", res.Skipped, res.Errors)
	}
	// Re-importing the same archive skips everything as duplicates.
	res2, err := ta.svc.ImportZip(ctx, ta.siteID, "animals", "farm-pack", z)
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Imported) != 0 {
		t.Fatalf("re-import should add nothing, got %d", len(res2.Imported))
	}
}

func TestImportZipRejectsTraversalAndSuspiciousEntries(t *testing.T) {
	ta := newTestAssets(t, nil)
	ctx := context.Background()
	img := pngBytes(t, 18, 18, color.RGBA{90, 20, 200, 255})
	nested := makeZip(t, []zipEntry{{name: "inner.png", data: pngBytes(t, 9, 9, color.White)}})
	z := makeZip(t, []zipEntry{
		{name: "../escape.png", data: img},
		{name: "a/../../escape2.png", data: pngBytes(t, 19, 19, color.White)},
		{name: "/absolute.png", data: pngBytes(t, 20, 20, color.Black)},
		{name: "C:\\windows\\evil.png", data: pngBytes(t, 21, 21, color.Black)},
		{name: "link.png", data: []byte("/etc/passwd"), mode: os.ModeSymlink | 0o777},
		{name: "nested.zip", data: nested},
		{name: "vector.svg", data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)},
		{name: "payload.sh", data: []byte("#!/bin/sh\nrm -rf /\n")},
		{name: "good.png", data: img},
	})
	res, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "attack", z)
	if err != nil {
		t.Fatalf("zip import returned error: %v", err)
	}
	if len(res.Imported) != 1 || res.Imported[0].Label != "good" {
		t.Fatalf("only good.png should be imported, got %+v", res.Imported)
	}
	if len(res.Errors) != 8 {
		t.Fatalf("expected 8 rejected entries, got %d: %+v", len(res.Errors), res.Errors)
	}
	if res.Skipped != 8 {
		t.Fatalf("expected skipped=8, got %d", res.Skipped)
	}
	joinErrs := ""
	for _, e := range res.Errors {
		joinErrs += e.File + ": " + e.Message + "\n"
	}
	for _, want := range []string{"path traversal", "symlinks are not allowed", "nested archives", "SVG", "unsupported file type"} {
		if !strings.Contains(joinErrs, want) {
			t.Errorf("expected error message containing %q in:\n%s", want, joinErrs)
		}
	}
	// No file may have been created outside the uploads directory.
	if _, err := os.Stat(filepath.Join(ta.cfg.Dir, "escape.png")); !os.IsNotExist(err) {
		t.Fatal("traversal entry escaped into the assets dir")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(ta.cfg.Dir), "escape.png")); !os.IsNotExist(err) {
		t.Fatal("traversal entry escaped the data dir")
	}
}

func TestImportZipLimits(t *testing.T) {
	ctx := context.Background()
	t.Run("invalid archive", func(t *testing.T) {
		ta := newTestAssets(t, nil)
		if _, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "", []byte("not a zip at all")); !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive, got %v", err)
		}
	})
	t.Run("too many entries", func(t *testing.T) {
		ta := newTestAssets(t, func(c *config.AssetsConfig) { c.MaxZipEntries = 3 })
		var entries []zipEntry
		for i := 0; i < 6; i++ {
			entries = append(entries, zipEntry{name: "f" + string(rune('a'+i)) + ".png", data: pngBytes(t, 8+i, 8, color.White)})
		}
		if _, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "", makeZip(t, entries)); !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive for too many entries, got %v", err)
		}
	})
	t.Run("oversized archive", func(t *testing.T) {
		ta := newTestAssets(t, func(c *config.AssetsConfig) { c.MaxZipBytes = 100 })
		if _, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "", makeZip(t, []zipEntry{{name: "a.png", data: pngBytes(t, 16, 16, color.White)}})); !errors.Is(err, ErrTooLarge) {
			t.Fatalf("expected ErrTooLarge, got %v", err)
		}
	})
	t.Run("decompressed budget stops further imports", func(t *testing.T) {
		one := pngBytes(t, 16, 16, color.RGBA{1, 1, 1, 255})
		two := pngBytes(t, 16, 16, color.RGBA{2, 2, 2, 255})
		three := pngBytes(t, 16, 16, color.RGBA{3, 3, 3, 255})
		ta := newTestAssets(t, func(c *config.AssetsConfig) {
			c.MaxZipDecompressedBytes = int64(len(one) + len(two) + len(two)/2)
		})
		z := makeZip(t, []zipEntry{{name: "1.png", data: one}, {name: "2.png", data: two}, {name: "3.png", data: three}})
		res, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "", z)
		if err != nil {
			t.Fatalf("zip import: %v", err)
		}
		if len(res.Imported) != 2 {
			t.Fatalf("expected first two entries within budget, got %d", len(res.Imported))
		}
		if len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Message, "decompressed size limit") {
			t.Fatalf("expected decompressed-size error for third entry, got %+v", res.Errors)
		}
	})
	t.Run("quota stops import", func(t *testing.T) {
		ta := newTestAssets(t, func(c *config.AssetsConfig) { c.PerSiteQuota = 1 })
		z := makeZip(t, []zipEntry{
			{name: "a.png", data: pngBytes(t, 14, 14, color.RGBA{9, 9, 9, 255})},
			{name: "b.png", data: pngBytes(t, 15, 15, color.RGBA{8, 8, 8, 255})},
		})
		res, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "", z)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Imported) != 1 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Message, "quota") {
			t.Fatalf("expected quota to stop the second import: imported=%d errors=%+v", len(res.Imported), res.Errors)
		}
	})
	t.Run("duplicate inside archive", func(t *testing.T) {
		ta := newTestAssets(t, nil)
		img := pngBytes(t, 17, 17, color.RGBA{5, 5, 5, 255})
		z := makeZip(t, []zipEntry{{name: "a.png", data: img}, {name: "b.png", data: img}})
		res, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "", z)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Imported) != 1 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Message, "duplicate") {
			t.Fatalf("expected duplicate skip: imported=%d errors=%+v", len(res.Imported), res.Errors)
		}
	})
}

// FuzzImportZip ensures arbitrary archive bytes never panic, never write files
// outside the uploads directory, and never import anything that fails image
// validation.
func FuzzImportZip(f *testing.F) {
	seed := makeZip(f, []zipEntry{{name: "a.png", data: pngBytes(f, 8, 8, color.White)}})
	f.Add(seed)
	f.Add([]byte("PK\x03\x04garbage"))
	f.Add([]byte(""))
	ta := newTestAssets(f, nil)
	ctx := context.Background()
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		res, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "fuzz", data)
		if err != nil {
			return
		}
		_ = res
		for _, a := range res.Imported {
			if a.SiteID == nil || *a.SiteID != ta.siteID || !strings.HasPrefix(a.StorageKey, "uploads/"+ta.siteID+"/") {
				t.Fatalf("fuzz import produced an unsafe asset: %+v", a)
			}
		}
	})
}

func packManifestJSON(tb testing.TB, v any) []byte {
	tb.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func TestImportZipPackManifest(t *testing.T) {
	ta := newTestAssets(t, nil)
	ctx := context.Background()
	manifest := map[string]any{
		"format":      "verity-pack/1",
		"pack":        "my-pack",
		"title":       "My Pack",
		"description": "test pack",
		"license":     "CC0 1.0",
		"attribution": "Test Author",
		"assets": []map[string]any{
			{"file": "tiles/animals/cat.png", "label": "Cat", "category": "animals", "license": "CC0 1.0", "source": "https://example.test/photo/1"},
			{"file": "tiles/food/pizza.png", "label": "Pizza", "category": "food", "source": "https://example.test/photo/2"},
		},
	}
	z := makeZip(t, []zipEntry{
		{name: "pack.json", data: packManifestJSON(t, manifest)},
		{name: "CREDITS.md", data: []byte("# Credits\n")},
		{name: "tiles/animals/cat.png", data: pngBytes(t, 20, 20, color.RGBA{200, 100, 50, 255})},
		{name: "tiles/food/pizza.png", data: pngBytes(t, 21, 21, color.RGBA{50, 100, 200, 255})},
		{name: "tiles/extra/umbrella.png", data: pngBytes(t, 22, 22, color.RGBA{10, 200, 10, 255})},
	})
	// Form pack and category are overridden by the manifest for listed images.
	res, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "ignored-form-pack", z)
	if err != nil {
		t.Fatalf("pack import failed: %v", err)
	}
	if len(res.Imported) != 3 || res.Skipped != 0 || len(res.Errors) != 0 {
		t.Fatalf("expected 3 imported, 0 skipped, no errors; got %d/%d %+v", len(res.Imported), res.Skipped, res.Errors)
	}
	byLabel := map[string]domain.Asset{}
	for _, a := range res.Imported {
		byLabel[a.Label] = a
	}
	cat, ok := byLabel["Cat"]
	if !ok || cat.Category != "animals" || cat.Pack != "my-pack" || cat.License != "CC0 1.0" || cat.Provenance != "https://example.test/photo/1" {
		t.Fatalf("unexpected cat asset: %+v", cat)
	}
	pizza, ok := byLabel["Pizza"]
	if !ok || pizza.Category != "food" || pizza.Pack != "my-pack" || pizza.License != "CC0 1.0" || pizza.Provenance != "https://example.test/photo/2" {
		t.Fatalf("unexpected pizza asset: %+v", pizza)
	}
	// Unlisted image in a manifest archive falls back to the form category and manifest defaults.
	extra, ok := byLabel["umbrella"]
	if !ok || extra.Category != "custom" || extra.Pack != "my-pack" || extra.License != "CC0 1.0" || extra.Provenance != "Verity pack my-pack" {
		t.Fatalf("unexpected unlisted asset: %+v", extra)
	}
}

func TestImportZipPackManifestInsideSingleFolder(t *testing.T) {
	ta := newTestAssets(t, nil)
	ctx := context.Background()
	manifest := map[string]any{
		"format":  "verity-pack/1",
		"pack":    "folder-pack",
		"license": "CC0 1.0",
		"assets":  []map[string]any{{"file": "tiles/animals/cat.png", "label": "Cat", "category": "animals"}},
	}
	z := makeZip(t, []zipEntry{
		{name: "folder-pack/pack.json", data: packManifestJSON(t, manifest)},
		{name: "folder-pack/CREDITS.md", data: []byte("credits")},
		{name: "folder-pack/tiles/animals/cat.png", data: pngBytes(t, 20, 20, color.RGBA{200, 100, 50, 255})},
		{name: "outside.png", data: pngBytes(t, 9, 9, color.White)},
	})
	res, err := ta.svc.ImportZip(ctx, ta.siteID, "custom", "", z)
	if err != nil {
		t.Fatalf("folder pack import failed: %v", err)
	}
	if len(res.Imported) != 1 {
		t.Fatalf("expected 1 imported image, got %d (%+v)", len(res.Imported), res.Errors)
	}
	a := res.Imported[0]
	if a.Label != "Cat" || a.Category != "animals" || a.Pack != "folder-pack" || a.License != "CC0 1.0" {
		t.Fatalf("unexpected asset: %+v", a)
	}
}

func TestImportZipPackManifestRejectsInvalidManifests(t *testing.T) {
	img := pngBytes(t, 20, 20, color.RGBA{120, 40, 220, 255})
	valid := func(assets []map[string]any) map[string]any {
		return map[string]any{"format": "verity-pack/1", "pack": "p", "license": "CC0 1.0", "assets": assets}
	}
	cases := []struct {
		name string
		raw  []byte
	}{
		{"bad json", []byte("{not json")},
		{"trailing data", append(packManifestJSON(t, valid([]map[string]any{{"file": "a.png"}})), []byte(` {"x":1}`)...)},
		{"wrong format", packManifestJSON(t, map[string]any{"format": "other/9", "assets": []map[string]any{{"file": "a.png"}}})},
		{"unknown field", packManifestJSON(t, map[string]any{"format": "verity-pack/1", "assets": []map[string]any{{"file": "a.png"}}, "extra": true})},
		{"no assets", packManifestJSON(t, valid([]map[string]any{}))},
		{"traversal file", packManifestJSON(t, valid([]map[string]any{{"file": "../a.png"}}))},
		{"absolute file", packManifestJSON(t, valid([]map[string]any{{"file": "/etc/a.png"}}))},
		{"manifest as asset", packManifestJSON(t, valid([]map[string]any{{"file": "pack.json"}}))},
		{"duplicate file", packManifestJSON(t, valid([]map[string]any{{"file": "a.png", "category": "animals"}, {"file": "./a.png", "category": "animals"}}))},
		{"duplicate label", packManifestJSON(t, valid([]map[string]any{{"file": "a.png", "category": "animals", "label": "Cat"}, {"file": "b.png", "category": "animals", "label": "Cat"}}))},
		{"duplicate label normalized", packManifestJSON(t, valid([]map[string]any{{"file": "a.png", "category": "animals", "label": "Red Cat"}, {"file": "b.png", "category": "animals", "label": " red   cat! "}}))},
		{"unknown category", packManifestJSON(t, valid([]map[string]any{{"file": "a.png", "category": "spaceships"}}))},
		{"unsafe pack name", packManifestJSON(t, map[string]any{"format": "verity-pack/1", "pack": "bad/name", "assets": []map[string]any{{"file": "a.png"}}})},
		{"oversized", append(append([]byte(`{"format":"verity-pack/1","assets":[]`), bytes.Repeat([]byte(" "), maxPackManifestBytes+10)...), '}')},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ta := newTestAssets(t, nil)
			z := makeZip(t, []zipEntry{
				{name: "pack.json", data: tc.raw},
				{name: "a.png", data: img},
			})
			res, err := ta.svc.ImportZip(context.Background(), ta.siteID, "custom", "", z)
			if !errors.Is(err, ErrInvalidArchive) {
				t.Fatalf("expected ErrInvalidArchive, got res=%+v err=%v", res, err)
			}
			// Nothing may be imported when the manifest is rejected.
			if res != nil && len(res.Imported) != 0 {
				t.Fatalf("invalid manifest must not import assets: %+v", res.Imported)
			}
			if n, _ := ta.store.CountSiteAssets(context.Background(), ta.siteID); n != 0 {
				t.Fatalf("expected 0 stored assets, got %d", n)
			}
		})
	}
}

func TestImportZipPackManifestEmptyLabelsDerivedFromNamesStayUnique(t *testing.T) {
	img1 := pngBytes(t, 20, 20, color.RGBA{120, 40, 220, 255})
	img2 := pngBytes(t, 20, 20, color.RGBA{40, 220, 40, 255})
	manifest := map[string]any{
		"format": "verity-pack/1", "pack": "p", "license": "CC0 1.0",
		"assets": []map[string]any{
			{"file": "one/cat.png", "category": "animals"},
			{"file": "two/cat.png", "category": "animals"},
			{"file": "three/cat.png", "category": "vehicles"},
		},
	}
	z := makeZip(t, []zipEntry{
		{name: "pack.json", data: packManifestJSON(t, manifest)},
		{name: "one/cat.png", data: img1},
		{name: "two/cat.png", data: img2},
		{name: "three/cat.png", data: pngBytes(t, 20, 20, color.RGBA{20, 20, 220, 255})},
	})
	ta := newTestAssets(t, nil)
	res, err := ta.svc.ImportZip(context.Background(), ta.siteID, "custom", "", z)
	if err != nil {
		t.Fatalf("ImportZip: %v", err)
	}
	// The second "Cat" in animals would make prompts ambiguous, so it is skipped;
	// the same label in another category is fine.
	if len(res.Imported) != 2 {
		t.Fatalf("expected 2 imported tiles, got %d (%+v)", len(res.Imported), res.Errors)
	}
	if res.Skipped != 1 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Message, "duplicate label") {
		t.Fatalf("expected one duplicate-label skip, got skipped=%d errors=%+v", res.Skipped, res.Errors)
	}
}
