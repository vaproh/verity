// Command checkpacks validates the add-on asset packs under packs/: manifest
// structure, category and label rules, 256x256 image dimensions, file sizes
// and the upload limits that apply when a pack is imported as a ZIP archive.
//
//	go run ./scripts/checkpacks
package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/image/webp"

	"github.com/vaproh/verity/internal/assets"
	"github.com/vaproh/verity/internal/domain"
)

const (
	manifestFormat     = "verity-pack/1"
	tileSize           = 256
	maxImageBytes      = 5 << 20
	maxZipBytes        = 20 << 20
	maxZipEntries      = 200
	maxZipDecompressed = 60 << 20
)

type manifest struct {
	Format      string  `json:"format"`
	Pack        string  `json:"pack"`
	Title       string  `json:"title"`
	Description string  `json:"description"`
	License     string  `json:"license"`
	Attribution string  `json:"attribution"`
	Assets      []asset `json:"assets"`
}

type asset struct {
	File     string `json:"file"`
	Label    string `json:"label"`
	Category string `json:"category"`
	License  string `json:"license"`
	Source   string `json:"source"`
}

func validCategory(c string) bool {
	for _, known := range domain.ImageCategories {
		if c == known {
			return true
		}
	}
	return c == "custom"
}

func decodeConfig(data []byte) (image.Config, string, error) {
	switch {
	case bytes.HasPrefix(data, []byte("\x89PNG\r\n\x1a\n")):
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		return cfg, "png", err
	case len(data) > 2 && data[0] == 0xff && data[1] == 0xd8:
		cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
		return cfg, "jpeg", err
	case len(data) > 12 && string(data[0:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		cfg, err := webp.DecodeConfig(bytes.NewReader(data))
		return cfg, "webp", err
	}
	return image.Config{}, "", errors.New("unrecognised image format")
}

func checkPack(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "pack.json"))
	if err != nil {
		return fmt.Errorf("pack.json: %w", err)
	}
	var m manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return fmt.Errorf("pack.json: %w", err)
	}
	if dec.More() {
		return errors.New("pack.json: trailing data")
	}
	name := filepath.Base(dir)
	if m.Format != manifestFormat {
		return fmt.Errorf("format must be %q", manifestFormat)
	}
	if m.Pack != name {
		return fmt.Errorf("pack %q must match the directory name %q", m.Pack, name)
	}
	if m.Title == "" || m.License == "" {
		return errors.New("title and license are required")
	}
	if len(m.Assets) == 0 {
		return errors.New("assets is empty")
	}
	if len(m.Assets)+2 > maxZipEntries { // + pack.json + CREDITS.md
		return fmt.Errorf("%d assets exceed the %d-entry ZIP limit", len(m.Assets), maxZipEntries)
	}
	files := map[string]bool{}
	labels := map[string]bool{}
	perCategory := map[string]int{}
	var total int64
	for i, a := range m.Assets {
		if a.File == "" || strings.HasPrefix(a.File, "/") || strings.Contains(a.File, "..") || path.Clean(a.File) != a.File {
			return fmt.Errorf("asset %d: unsafe file path %q", i+1, a.File)
		}
		if files[a.File] {
			return fmt.Errorf("asset %d: duplicate file %q", i+1, a.File)
		}
		files[a.File] = true
		if !validCategory(a.Category) {
			return fmt.Errorf("asset %q: unknown category %q", a.File, a.Category)
		}
		normLabel := assets.NormalizeLabel(a.Label)
		if n := len([]rune(strings.TrimSpace(a.Label))); n == 0 || n > 60 || normLabel == "" {
			return fmt.Errorf("asset %q: label must be 1..60 usable characters", a.File)
		}
		key := a.Category + "/" + normLabel
		if labels[key] {
			return fmt.Errorf("asset %q: duplicate label %q in category %s", a.File, a.Label, a.Category)
		}
		labels[key] = true
		abs := filepath.Join(dir, filepath.FromSlash(a.File))
		info, err := os.Stat(abs)
		if err != nil {
			return fmt.Errorf("asset %q: %w", a.File, err)
		}
		if info.Size() > maxImageBytes {
			return fmt.Errorf("asset %q: %d bytes exceeds the %d-byte image limit", a.File, info.Size(), maxImageBytes)
		}
		total += info.Size()
		data, err := os.ReadFile(abs)
		if err != nil {
			return err
		}
		cfg, format, err := decodeConfig(data)
		if err != nil {
			return fmt.Errorf("asset %q: %w", a.File, err)
		}
		if cfg.Width != tileSize || cfg.Height != tileSize {
			return fmt.Errorf("asset %q: %dx%d %s, expected %dx%d", a.File, cfg.Width, cfg.Height, format, tileSize, tileSize)
		}
		perCategory[a.Category]++
	}
	if _, err := os.Stat(filepath.Join(dir, "CREDITS.md")); err != nil {
		return errors.New("CREDITS.md is required")
	}
	// Best effort ZIP size check: compression of these formats is marginal, so
	// require the uncompressed payload (plus manifest + credits + headers) to
	// stay under the 20 MiB upload cap.
	credits, _ := os.Stat(filepath.Join(dir, "CREDITS.md"))
	if total+int64(len(raw))+credits.Size()+256*int64(len(m.Assets)) > maxZipBytes {
		return fmt.Errorf("pack payload is ~%d bytes, over the %d-byte ZIP limit", total+int64(len(raw))+credits.Size(), maxZipBytes)
	}
	if total+int64(len(raw))+credits.Size() > maxZipDecompressed {
		return fmt.Errorf("pack payload exceeds the %d-byte decompressed limit", maxZipDecompressed)
	}
	// Every image in the directory must be declared in the manifest.
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if rel == "pack.json" || rel == "CREDITS.md" || rel == "preview.png" || rel == "README.md" {
			return nil
		}
		if !files[rel] {
			return fmt.Errorf("file %q is not listed in pack.json", rel)
		}
		return nil
	})
	if err != nil {
		return err
	}
	cats := make([]string, 0, len(perCategory))
	for c, n := range perCategory {
		cats = append(cats, fmt.Sprintf("%s=%d", c, n))
	}
	sort.Strings(cats)
	fmt.Printf("%-14s %3d tiles  %5.1f KiB  %s\n", name, len(m.Assets), float64(total)/1024, strings.Join(cats, " "))
	return nil
}

func main() {
	root := flag.String("dir", "packs", "directory containing pack folders")
	flag.Parse()
	entries, err := os.ReadDir(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "checkpacks:", err)
		os.Exit(1)
	}
	checked := 0
	failed := false
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(*root, e.Name(), "pack.json")); err != nil {
			continue
		}
		checked++
		if err := checkPack(filepath.Join(*root, e.Name())); err != nil {
			failed = true
			fmt.Fprintf(os.Stderr, "%s: %v\n", e.Name(), err)
		}
	}
	if checked == 0 {
		fmt.Fprintln(os.Stderr, "checkpacks: no packs found under", *root)
		os.Exit(1)
	}
	// Confirm generated archives (if present) are valid, bounded ZIP files.
	for _, dir := range []string{filepath.Join(*root, "dist")} {
		zips, _ := filepath.Glob(filepath.Join(dir, "*.zip"))
		for _, z := range zips {
			info, err := os.Stat(z)
			if err != nil || info.Size() > maxZipBytes {
				failed = true
				fmt.Fprintf(os.Stderr, "%s: archive exceeds the %d-byte limit\n", z, maxZipBytes)
				continue
			}
			zr, err := zip.OpenReader(z)
			if err != nil {
				failed = true
				fmt.Fprintf(os.Stderr, "%s: invalid zip: %v\n", z, err)
				continue
			}
			var unzipped uint64
			for _, f := range zr.File {
				unzipped += f.UncompressedSize64
			}
			_ = zr.Close()
			if len(zr.File) > maxZipEntries || unzipped > maxZipDecompressed {
				failed = true
				fmt.Fprintf(os.Stderr, "%s: %d entries / %d bytes exceeds ZIP limits\n", z, len(zr.File), unzipped)
				continue
			}
			fmt.Printf("%-24s %5.1f KiB compressed, %d entries\n", filepath.Base(z), float64(info.Size())/1024, len(zr.File))
		}
	}
	if failed {
		os.Exit(1)
	}
}
