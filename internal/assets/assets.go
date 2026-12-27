// Package assets manages Verity's image library: built-in illustration packs
// (embedded, read-only), per-site uploads and ZIP collection imports. Image
// bytes live on disk (or in the embedded FS for built-ins); metadata lives in
// SQLite.
package assets

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"golang.org/x/image/webp"

	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/storage"
	"github.com/vaproh/verity/internal/token"
)

var (
	ErrUnsupportedMedia  = errors.New("assets: unsupported media type (allowed: JPEG, PNG, WebP)")
	ErrInvalidImage      = errors.New("assets: image could not be decoded")
	ErrTooLarge          = errors.New("assets: file exceeds the size limit")
	ErrDimensionTooLarge = errors.New("assets: image dimensions exceed the limit")
	ErrQuotaExceeded     = errors.New("assets: site asset quota exceeded")
	ErrDuplicate         = errors.New("assets: an identical asset already exists for this site")
	ErrInvalidArchive    = errors.New("assets: invalid or unsafe zip archive")
	ErrInvalidCategory   = errors.New("assets: invalid category")
)

const (
	defaultUploadLicense    = "Operator-uploaded content"
	defaultUploadProvenance = "Uploaded via admin dashboard"

	// packManifestName / packManifestFormat define the optional add-on pack
	// manifest that can sit at the root of a ZIP collection. A pack is a
	// curated, multi-category set of tiles distributed as one archive.
	packManifestName     = "pack.json"
	packManifestFormat   = "verity-pack/1"
	maxPackManifestBytes = 512 << 10
	maxPackManifestItems = 1000
)

// PackManifest is the optional `pack.json` at the root of a pack ZIP archive.
// It assigns each listed image its own category, label, license and source so
// a single archive can install a multi-category pack.
type PackManifest struct {
	Format      string              `json:"format"`
	Pack        string              `json:"pack"`
	Title       string              `json:"title"`
	Description string              `json:"description"`
	License     string              `json:"license"`
	Attribution string              `json:"attribution"`
	Assets      []PackManifestAsset `json:"assets"`
}

// PackManifestAsset describes one image of a pack archive. File is relative
// to the archive root (or to the single top-level folder containing pack.json).
type PackManifestAsset struct {
	File     string `json:"file"`
	Label    string `json:"label"`
	Category string `json:"category"`
	License  string `json:"license"`
	Source   string `json:"source"`
}

// parsedManifest is a validated PackManifest plus lookup structures.
type parsedManifest struct {
	prefix      string // "" or "folder/" stripped from archive entry names
	pack        string // sanitized pack slug, "" when the manifest omits it
	license     string
	attribution string
	assets      map[string]packAssetMeta
}

type packAssetMeta struct {
	label    string
	category string
	license  string
	source   string
}

// ImportError describes one entry that was skipped during a ZIP import.
type ImportError struct {
	File    string `json:"file"`
	Message string `json:"message"`
}

// ImportResult summarises a ZIP collection import.
type ImportResult struct {
	Imported []domain.Asset `json:"imported"`
	Skipped  int            `json:"skipped"`
	Errors   []ImportError  `json:"errors"`
}

// Service implements asset seeding, upload, ZIP import, lookup and deletion.
type Service struct {
	cfg     config.AssetsConfig
	store   storage.Store
	builtin fs.FS
	log     *slog.Logger
	now     func() time.Time
}

// New creates an asset service. builtin is an fs.FS rooted at the built-in
// packs directory (containing manifest.json); it may be nil to disable seeding.
func New(cfg config.AssetsConfig, store storage.Store, builtin fs.FS, logger *slog.Logger) (*Service, error) {
	if store == nil {
		return nil, errors.New("assets: store is required")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, "uploads"), 0o750); err != nil {
		return nil, fmt.Errorf("assets: create directory: %w", err)
	}
	return &Service{cfg: cfg, store: store, builtin: builtin, log: logger, now: time.Now}, nil
}

// Config returns the effective asset limits.
func (s *Service) Config() config.AssetsConfig { return s.cfg }

// DeleteSiteUploads removes every uploaded file of a site. Call it after the
// site row has been deleted (its asset rows are removed by foreign-key
// cascade). Missing directories are not an error.
func (s *Service) DeleteSiteUploads(siteID string) error {
	if siteID == "" || strings.ContainsAny(siteID, `/\`) || siteID == "." || siteID == ".." {
		return errors.New("assets: invalid site id")
	}
	base := filepath.Clean(filepath.Join(s.cfg.Dir, "uploads")) + string(os.PathSeparator)
	dir := filepath.Clean(filepath.Join(s.cfg.Dir, "uploads", siteID))
	if !strings.HasPrefix(dir+string(os.PathSeparator), base) {
		return errors.New("assets: invalid site upload path")
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("assets: delete site uploads: %w", err)
	}
	return nil
}

type manifest struct {
	Version     int            `json:"version"`
	GeneratedBy string         `json:"generated_by"`
	License     string         `json:"license"`
	PackLicense string         `json:"pack_license"`
	Packs       []manifestPack `json:"packs"`
}

type manifestPack struct {
	Pack     string          `json:"pack"`
	Category string          `json:"category"`
	Title    string          `json:"title"`
	Assets   []manifestAsset `json:"assets"`
}

type manifestAsset struct {
	ID       string `json:"id"`
	File     string `json:"file"`
	Label    string `json:"label"`
	Category string `json:"category"`
	Width    int    `json:"width"`
	Height   int    `json:"height"`
}

// SeedBuiltins inserts the embedded built-in pack assets into the store
// (idempotently, keyed by asset ID).
func (s *Service) SeedBuiltins(ctx context.Context) (int, error) {
	if s.builtin == nil {
		return 0, nil
	}
	raw, err := fs.ReadFile(s.builtin, "manifest.json")
	if err != nil {
		return 0, fmt.Errorf("assets: read built-in manifest: %w", err)
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return 0, fmt.Errorf("assets: parse built-in manifest: %w", err)
	}
	if len(m.Packs) == 0 {
		return 0, errors.New("assets: built-in manifest contains no packs")
	}
	license := m.License
	if license == "" {
		license = "MIT"
	}
	provenance := "Original illustration generated for Verity (built-in pack)"
	created := time.Unix(0, 0).UTC()
	assets := make([]domain.Asset, 0, 256)
	for _, p := range m.Packs {
		for _, a := range p.Assets {
			if a.ID == "" || a.File == "" || a.Category == "" {
				return 0, fmt.Errorf("assets: manifest entry in pack %q is incomplete", p.Pack)
			}
			clean := path.Clean(a.File)
			if clean != a.File || strings.HasPrefix(clean, "..") || strings.HasPrefix(clean, "/") {
				return 0, fmt.Errorf("assets: manifest file path %q is not clean", a.File)
			}
			w, h := a.Width, a.Height
			if w == 0 || h == 0 {
				w, h = 256, 256
			}
			data, rerr := fs.ReadFile(s.builtin, clean)
			if rerr != nil {
				return 0, fmt.Errorf("assets: built-in asset %s is missing from the pack: %w", a.File, rerr)
			}
			mime, _, ok := sniffImage(data)
			if !ok {
				return 0, fmt.Errorf("assets: built-in asset %s is not a supported image", a.File)
			}
			sum := pq.HashBytes(data)
			assets = append(assets, domain.Asset{
				ID: a.ID, SiteID: nil, Pack: p.Pack, Category: a.Category, Label: a.Label,
				MIME: mime, Width: w, Height: h, SizeBytes: int64(len(data)),
				Digest: hex.EncodeToString(sum), StorageKey: clean,
				License: license, Provenance: provenance, CreatedAt: created, Builtin: true,
			})
		}
	}
	return s.store.SeedBuiltinAssets(ctx, assets)
}

// BuiltinFS exposes the embedded built-in pack filesystem.
func (s *Service) BuiltinFS() fs.FS { return s.builtin }

// ValidCategory reports whether c is an accepted upload category.
func ValidCategory(c string) bool {
	if c == "custom" {
		return true
	}
	for _, known := range domain.ImageCategories {
		if c == known {
			return true
		}
	}
	return false
}

func sanitizeLabel(s string, max int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.IsLetter(r), unicode.IsDigit(r), r == ' ', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		case r == '/', r == '\\':
			b.WriteRune('-')
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	rs := []rune(out)
	if len(rs) > max {
		out = string(rs[:max])
	}
	return out
}

// NormalizeLabel returns the canonical form of an asset label, used to detect
// ambiguous duplicate labels inside a category (case, spacing and punctuation
// insensitive). It matches what the importer stores after sanitizeLabel.
func NormalizeLabel(s string) string {
	return strings.ToLower(sanitizeLabel(s, 60))
}

func sanitizePack(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteRune('-')
		}
	}
	out := b.String()
	if out == "" {
		out = "upload"
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

// sniffImage identifies JPEG, PNG or WebP from content bytes.
func sniffImage(data []byte) (mime, ext string, ok bool) {
	switch {
	case len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}):
		return "image/png", ".png", true
	case len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff:
		return "image/jpeg", ".jpg", true
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return "image/webp", ".webp", true
	}
	return "", "", false
}

type imageInfo struct {
	mime, ext string
	width     int
	height    int
	digest    string
}

// validateImage checks type, size, dimensions and that the image fully decodes.
func (s *Service) validateImage(data []byte) (*imageInfo, error) {
	if int64(len(data)) > s.cfg.MaxUploadBytes {
		return nil, ErrTooLarge
	}
	if len(data) == 0 {
		return nil, ErrInvalidImage
	}
	mime, ext, ok := sniffImage(data)
	if !ok {
		return nil, ErrUnsupportedMedia
	}
	var (
		cfg    image.Config
		format string
		err    error
	)
	switch mime {
	case "image/png":
		cfg, err = png.DecodeConfig(bytes.NewReader(data))
		format = "png"
	case "image/jpeg":
		cfg, err = jpeg.DecodeConfig(bytes.NewReader(data))
		format = "jpeg"
	case "image/webp":
		cfg, err = webp.DecodeConfig(bytes.NewReader(data))
		format = "webp"
	}
	if err != nil {
		return nil, ErrInvalidImage
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > s.cfg.MaxImageDimension || cfg.Height > s.cfg.MaxImageDimension {
		return nil, ErrDimensionTooLarge
	}
	if int64(cfg.Width)*int64(cfg.Height) > int64(s.cfg.MaxImageDimension)*int64(s.cfg.MaxImageDimension) {
		return nil, ErrDimensionTooLarge
	}
	// Full decode proves the file is a complete image and not a polyglot with a
	// valid header. The dimension cap above bounds memory use.
	var dec image.Image
	switch format {
	case "png":
		dec, err = png.Decode(bytes.NewReader(data))
	case "jpeg":
		dec, err = jpeg.Decode(bytes.NewReader(data))
	case "webp":
		dec, err = webp.Decode(bytes.NewReader(data))
	}
	if err != nil || dec == nil {
		return nil, ErrInvalidImage
	}
	// Re-encode the movement: reject images whose decoded bounds disagree with
	// the header (should not happen, but fail closed).
	b := dec.Bounds()
	if b.Dx() != cfg.Width || b.Dy() != cfg.Height {
		return nil, ErrInvalidImage
	}
	sum := pq.HashBytes(data)
	return &imageInfo{mime: mime, ext: ext, width: cfg.Width, height: cfg.Height, digest: hex.EncodeToString(sum)}, nil
}

// ImportImage validates and stores a single uploaded image for a site.
func (s *Service) ImportImage(ctx context.Context, siteID, category, pack, label, filename string, data []byte) (*domain.Asset, error) {
	return s.importImage(ctx, siteID, category, pack, label, filename, defaultUploadLicense, defaultUploadProvenance, data)
}

// importImage is ImportImage with explicit license and provenance, used by
// pack manifest imports.
func (s *Service) importImage(ctx context.Context, siteID, category, pack, label, filename, license, provenance string, data []byte) (*domain.Asset, error) {
	if license == "" {
		license = defaultUploadLicense
	}
	if provenance == "" {
		provenance = defaultUploadProvenance
	}
	license = cleanMeta(license, 120)
	provenance = cleanMeta(provenance, 300)
	if license == "" {
		license = defaultUploadLicense
	}
	if provenance == "" {
		provenance = defaultUploadProvenance
	}
	if siteID == "" {
		return nil, errors.New("assets: site_id is required")
	}
	category = strings.TrimSpace(strings.ToLower(category))
	if category == "" {
		category = "custom"
	}
	if !ValidCategory(category) {
		return nil, ErrInvalidCategory
	}
	if label == "" {
		base := filepath.Base(strings.ReplaceAll(filename, "\\", "/"))
		label = strings.TrimSuffix(base, filepath.Ext(base))
	}
	label = sanitizeLabel(label, 60)
	if label == "" {
		label = "Uploaded image"
	}
	pack = sanitizePack(pack)
	info, err := s.validateImage(data)
	if err != nil {
		return nil, err
	}
	used, err := s.store.CountSiteAssets(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if used >= s.cfg.PerSiteQuota {
		return nil, ErrQuotaExceeded
	}
	id := token.NewID(token.PrefixAsset, 16)
	relKey := path.Join("uploads", siteID, id+info.ext)
	absPath := filepath.Join(s.cfg.Dir, filepath.FromSlash(relKey))
	if err := os.MkdirAll(filepath.Dir(absPath), 0o750); err != nil {
		return nil, fmt.Errorf("assets: create upload directory: %w", err)
	}
	f, err := os.OpenFile(absPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return nil, fmt.Errorf("assets: write upload: %w", err)
	}
	if _, werr := f.Write(data); werr != nil {
		_ = f.Close()
		_ = os.Remove(absPath)
		return nil, fmt.Errorf("assets: write upload: %w", werr)
	}
	if cerr := f.Close(); cerr != nil {
		_ = os.Remove(absPath)
		return nil, fmt.Errorf("assets: write upload: %w", cerr)
	}
	now := s.now().UTC()
	asset := &domain.Asset{
		ID: id, SiteID: &siteID, Pack: pack, Category: category, Label: label,
		MIME: info.mime, Width: info.width, Height: info.height, SizeBytes: int64(len(data)),
		Digest: info.digest, StorageKey: relKey, License: license,
		Provenance: provenance, CreatedAt: now,
	}
	if err := s.store.CreateAsset(ctx, asset); err != nil {
		_ = os.Remove(absPath)
		if errors.Is(err, storage.ErrConflict) {
			return nil, ErrDuplicate
		}
		return nil, err
	}
	return asset, nil
}

// ImportLimits are the ZIP safety limits taken from configuration.
type ImportLimits struct {
	MaxZipBytes     int64
	MaxEntries      int
	MaxDecompressed int64
	MaxUploadBytes  int64
}

// Limits returns the effective ZIP import limits.
func (s *Service) Limits() ImportLimits {
	return ImportLimits{
		MaxZipBytes: s.cfg.MaxZipBytes, MaxEntries: s.cfg.MaxZipEntries,
		MaxDecompressed: s.cfg.MaxZipDecompressedBytes, MaxUploadBytes: s.cfg.MaxUploadBytes,
	}
}

// ImportZip imports a ZIP archive of images as a site collection. The archive
// is parsed in memory; nothing is extracted to disk except validated images.
// Malicious entries are skipped and reported, and never written.
func (s *Service) ImportZip(ctx context.Context, siteID, category, pack string, data []byte) (*ImportResult, error) {
	if siteID == "" {
		return nil, errors.New("assets: site_id is required")
	}
	if int64(len(data)) > s.cfg.MaxZipBytes {
		return nil, ErrTooLarge
	}
	category = strings.TrimSpace(strings.ToLower(category))
	if category == "" {
		category = "custom"
	}
	if !ValidCategory(category) {
		return nil, ErrInvalidCategory
	}
	if len(data) == 0 {
		return nil, ErrInvalidArchive
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, ErrInvalidArchive
	}
	if len(zr.File) > s.cfg.MaxZipEntries {
		return nil, fmt.Errorf("%w: archive has %d entries (limit %d)", ErrInvalidArchive, len(zr.File), s.cfg.MaxZipEntries)
	}
	manifest, merr := readPackManifest(zr)
	if merr != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidArchive, merr)
	}
	pack = sanitizePack(pack)
	if manifest != nil && manifest.pack != "" {
		pack = manifest.pack
	}
	res := &ImportResult{Imported: []domain.Asset{}, Errors: []ImportError{}}
	used, err := s.store.CountSiteAssets(ctx, siteID)
	if err != nil {
		return nil, err
	}
	seenHashes := map[string]bool{}
	seenLabels := map[string]bool{}
	var totalDecompressed int64

	for _, f := range zr.File {
		name := f.Name
		norm := strings.ReplaceAll(name, "\\", "/")
		clean := path.Clean(norm)

		// Directory entries and macOS metadata are ignored silently.
		if strings.HasSuffix(norm, "/") || f.FileInfo().IsDir() {
			continue
		}
		if strings.HasPrefix(clean, "__MACOSX/") || path.Base(clean) == ".DS_Store" {
			res.Skipped++
			continue
		}
		// rel is the entry path relative to the pack root when a manifest names
		// a single top-level folder around the pack.
		rel := clean
		if manifest != nil {
			if manifest.prefix != "" {
				if !strings.HasPrefix(clean, manifest.prefix) {
					res.Skipped++
					continue
				}
				rel = strings.TrimPrefix(clean, manifest.prefix)
			}
			if isPackMetadata(rel) {
				continue // pack.json, CREDITS.md, LICENSE, README.md: metadata, not assets
			}
		}
		bad := func(msg string) {
			res.Skipped++
			res.Errors = append(res.Errors, ImportError{File: truncateName(name), Message: msg})
		}
		// Structural safety checks first: reject traversal, absolute paths,
		// symlinks, special files, encryption and oversized declarations.
		if norm == "" || strings.HasPrefix(norm, "/") || strings.Contains(norm, ":") && len(norm) > 1 && norm[1] == ':' {
			bad("unsafe entry path")
			continue
		}
		if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(norm, "../") || strings.Contains(norm, "/..") {
			bad("path traversal is not allowed")
			continue
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			bad("symlinks are not allowed")
			continue
		}
		if !mode.IsRegular() {
			bad("special files are not allowed")
			continue
		}
		if f.Flags&0x1 != 0 {
			bad("encrypted entries are not allowed")
			continue
		}
		if f.UncompressedSize64 > uint64(s.cfg.MaxUploadBytes) {
			bad("entry exceeds the image size limit")
			continue
		}
		if f.UncompressedSize64 > uint64(s.cfg.MaxZipDecompressedBytes) || totalDecompressed+int64(f.UncompressedSize64) > s.cfg.MaxZipDecompressedBytes {
			bad("archive decompressed size limit exceeded")
			continue
		}
		lower := strings.ToLower(clean)
		if strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".svg") {
			bad("SVG and nested archives are not allowed")
			continue
		}
		if used >= s.cfg.PerSiteQuota {
			bad("site asset quota exceeded")
			continue
		}
		rc, oerr := f.Open()
		if oerr != nil {
			bad("entry could not be read")
			continue
		}
		// Bound the actual read to both the per-image limit and the remaining
		// total decompression budget, regardless of declared sizes.
		remaining := s.cfg.MaxZipDecompressedBytes - totalDecompressed
		limit := s.cfg.MaxUploadBytes
		if remaining < limit {
			limit = remaining
		}
		if limit < 0 {
			limit = 0
		}
		content, rerr := io.ReadAll(io.LimitReader(rc, limit+1))
		_ = rc.Close()
		if rerr != nil {
			bad("entry could not be read")
			continue
		}
		totalDecompressed += int64(len(content))
		if int64(len(content)) > s.cfg.MaxUploadBytes {
			bad("entry exceeds the image size limit")
			continue
		}
		if totalDecompressed > s.cfg.MaxZipDecompressedBytes {
			bad("archive decompressed size limit exceeded")
			continue
		}
		if len(content) == 0 {
			bad("empty file")
			continue
		}
		// Only files that pass content validation are imported.
		if _, _, ok := sniffImage(content); !ok {
			bad("unsupported file type (allowed: JPEG, PNG, WebP)")
			continue
		}
		info, verr := s.validateImage(content)
		if verr != nil {
			bad(verr.Error())
			continue
		}
		if seenHashes[info.digest] {
			res.Skipped++
			res.Errors = append(res.Errors, ImportError{File: truncateName(name), Message: "duplicate image in archive"})
			continue
		}
		base := path.Base(clean)
		assetCategory, label, license, provenance := category, "", "", ""
		if manifest != nil {
			license = manifest.license
			provenance = defaultUploadProvenance
			if manifest.pack != "" {
				provenance = "Verity pack " + manifest.pack
			}
			if ma, ok := manifest.assets[rel]; ok {
				if ma.category != "" {
					assetCategory = ma.category
				}
				label = ma.label
				if ma.license != "" {
					license = ma.license
				}
				if ma.source != "" {
					provenance = ma.source
				}
			}
		}
		if label == "" {
			label = sanitizeLabel(strings.TrimSuffix(base, path.Ext(base)), 60)
		}
		if label == "" {
			label = "Imported image"
		}
		if manifest != nil {
			// Manifest imports must not produce two tiles with the same label
			// in one category: prompts like "select all apples" would become
			// ambiguous. Empty labels fall back to file names here.
			key := assetCategory + "\x00" + NormalizeLabel(label)
			if seenLabels[key] {
				bad("duplicate label in category")
				continue
			}
			seenLabels[key] = true
		}
		// importImage re-validates the bytes and writes the file only after all
		// checks pass. Duplicate assets on the site are skipped.
		asset, ierr := s.importImage(ctx, siteID, assetCategory, pack, label, base, license, provenance, content)
		if ierr != nil {
			switch {
			case errors.Is(ierr, ErrDuplicate):
				seenHashes[info.digest] = true
				res.Skipped++
				res.Errors = append(res.Errors, ImportError{File: truncateName(name), Message: "identical asset already exists for this site"})
			case errors.Is(ierr, ErrQuotaExceeded):
				bad("site asset quota exceeded")
			default:
				bad(ierr.Error())
			}
			continue
		}
		seenHashes[info.digest] = true
		used++
		res.Imported = append(res.Imported, *asset)
	}
	return res, nil
}

// isPackMetadata reports whether a pack-root entry is human or machine
// metadata rather than an image. Only exact known names are ignored so that
// unexpected files are still reported as skipped.
func isPackMetadata(rel string) bool {
	switch strings.ToLower(rel) {
	case packManifestName, "credits.md", "attribution.md", "readme.md", "license", "license.md", "license.txt":
		return true
	}
	return false
}

// cleanMeta trims control characters and whitespace from a free-text metadata
// value and bounds its length in runes.
func cleanMeta(s string, max int) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteRune(' ')
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if rs := []rune(out); len(rs) > max {
		out = string(rs[:max])
	}
	return out
}

// normalizeZipRelPath cleans an archive-relative path and rejects absolute,
// traversing and drive-qualified names. It is used for manifest references.
func normalizeZipRelPath(p string) (string, bool) {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "../") || strings.Contains(p, "/..") || p == ".." {
		return "", false
	}
	if len(p) > 1 && p[1] == ':' {
		return "", false
	}
	clean := path.Clean(p)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", false
	}
	return clean, true
}

// readPackManifest looks for pack.json at the archive root or inside a single
// top-level folder. It returns nil when the archive has no manifest.
func readPackManifest(zr *zip.Reader) (*parsedManifest, error) {
	var candidate *zip.File
	prefix := ""
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		norm := strings.ReplaceAll(f.Name, "\\", "/")
		clean := path.Clean(norm)
		if strings.HasPrefix(clean, "__MACOSX/") {
			continue
		}
		if clean == packManifestName {
			if candidate != nil {
				return nil, errors.New("multiple pack.json manifests in archive")
			}
			candidate, prefix = f, ""
		} else if strings.HasSuffix(clean, "/"+packManifestName) && !strings.Contains(strings.TrimSuffix(clean, "/"+packManifestName), "/") {
			if candidate != nil {
				return nil, errors.New("multiple pack.json manifests in archive")
			}
			candidate, prefix = f, strings.TrimSuffix(clean, packManifestName)
		}
	}
	if candidate == nil {
		return nil, nil
	}
	if candidate.UncompressedSize64 > maxPackManifestBytes {
		return nil, errors.New("pack.json is too large")
	}
	rc, err := candidate.Open()
	if err != nil {
		return nil, errors.New("pack.json could not be read")
	}
	raw, rerr := io.ReadAll(io.LimitReader(rc, maxPackManifestBytes+1))
	_ = rc.Close()
	if rerr != nil {
		return nil, errors.New("pack.json could not be read")
	}
	if len(raw) > maxPackManifestBytes {
		return nil, errors.New("pack.json is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var pm PackManifest
	if err := dec.Decode(&pm); err != nil {
		return nil, fmt.Errorf("pack.json is not valid: %v", err)
	}
	if dec.More() {
		return nil, errors.New("pack.json contains trailing data")
	}
	if pm.Format != packManifestFormat {
		return nil, fmt.Errorf("pack.json format must be %q", packManifestFormat)
	}
	out := &parsedManifest{
		prefix:      prefix,
		pack:        cleanMeta(pm.Pack, 40),
		license:     cleanMeta(pm.License, 120),
		attribution: cleanMeta(pm.Attribution, 500),
		assets:      make(map[string]packAssetMeta, len(pm.Assets)),
	}
	if out.pack != "" && sanitizePack(out.pack) != out.pack {
		return nil, errors.New("pack.json pack name may only contain letters, digits, '-' and '_'")
	}
	if len(pm.Assets) == 0 {
		return nil, errors.New("pack.json lists no assets")
	}
	if len(pm.Assets) > maxPackManifestItems {
		return nil, fmt.Errorf("pack.json lists more than %d assets", maxPackManifestItems)
	}
	seenLabels := make(map[string]bool, len(pm.Assets))
	for i, a := range pm.Assets {
		file, ok := normalizeZipRelPath(a.File)
		if !ok || isPackMetadata(file) {
			return nil, fmt.Errorf("pack.json asset %d has an unsafe file path", i+1)
		}
		if _, dup := out.assets[file]; dup {
			return nil, fmt.Errorf("pack.json lists %q more than once", file)
		}
		cat := strings.ToLower(strings.TrimSpace(a.Category))
		if cat != "" && !ValidCategory(cat) {
			return nil, fmt.Errorf("pack.json asset %q has unknown category %q", file, a.Category)
		}
		label := sanitizeLabel(a.Label, 60)
		if label != "" {
			key := cat + "\x00" + NormalizeLabel(label)
			if seenLabels[key] {
				return nil, fmt.Errorf("pack.json lists duplicate label %q in category %q", a.Label, cat)
			}
			seenLabels[key] = true
		}
		out.assets[file] = packAssetMeta{
			label:    label,
			category: cat,
			license:  cleanMeta(a.License, 120),
			source:   cleanMeta(a.Source, 300),
		}
	}
	return out, nil
}

func truncateName(s string) string {
	if len(s) > 160 {
		return s[:160]
	}
	return s
}

// Delete removes a site-owned asset from the store and its file from disk.
func (s *Service) Delete(ctx context.Context, siteID, id string) error {
	if siteID == "" {
		return errors.New("assets: site_id is required")
	}
	asset, err := s.store.GetAsset(ctx, id)
	if err != nil {
		return err
	}
	if asset.SiteID == nil || *asset.SiteID != siteID {
		return storage.ErrNotFound
	}
	if err := s.store.DeleteAsset(ctx, id, siteID); err != nil {
		return err
	}
	if strings.HasPrefix(asset.StorageKey, "uploads/") {
		abs := filepath.Join(s.cfg.Dir, filepath.FromSlash(asset.StorageKey))
		cleanDir := filepath.Clean(filepath.Join(s.cfg.Dir, "uploads")) + string(os.PathSeparator)
		if strings.HasPrefix(filepath.Clean(abs), cleanDir) {
			if rerr := os.Remove(abs); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				s.log.Warn("asset row deleted but file removal failed", "asset_id", id, "error", rerr)
			}
		}
	}
	return nil
}

// Read returns the image bytes of an asset and its size.
func (s *Service) Read(asset *domain.Asset) ([]byte, error) {
	if asset == nil {
		return nil, storage.ErrNotFound
	}
	if asset.SiteID == nil {
		if s.builtin == nil {
			return nil, fs.ErrNotExist
		}
		clean := path.Clean(asset.StorageKey)
		if clean != asset.StorageKey || strings.HasPrefix(clean, "..") || strings.HasPrefix(clean, "/") {
			return nil, fs.ErrNotExist
		}
		return fs.ReadFile(s.builtin, clean)
	}
	if !strings.HasPrefix(asset.StorageKey, "uploads/") {
		return nil, fs.ErrNotExist
	}
	abs := filepath.Join(s.cfg.Dir, filepath.FromSlash(asset.StorageKey))
	return os.ReadFile(abs)
}

// ReconcileDigests recomputes SHA3-512 digests of stored uploads after the v3
// cryptographic migration. Built-ins are reconciled by SeedBuiltins.
func (s *Service) ReconcileDigests(ctx context.Context) (int, error) {
	offset := 0
	updated := 0
	for {
		list, total, err := s.store.ListAssets(ctx, storage.AssetFilter{Scope: "site", Limit: 500, Offset: offset})
		if err != nil {
			return updated, err
		}
		if len(list) == 0 {
			break
		}
		for i := range list {
			a := &list[i]
			if a.SiteID == nil {
				continue
			}
			data, rerr := s.Read(a)
			if rerr != nil {
				continue
			}
			want := hex.EncodeToString(pq.HashBytes(data))
			if a.Digest != want {
				if uerr := s.store.SetAssetDigest(ctx, a.ID, want); uerr != nil {
					return updated, uerr
				}
				updated++
			}
		}
		offset += len(list)
		if offset >= total {
			break
		}
	}
	return updated, nil
}
