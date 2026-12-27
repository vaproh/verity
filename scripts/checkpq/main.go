// Command checkpq enforces Verity's first-party post-quantum crypto policy:
// no SHA-256, legacy hashes, legacy password KDFs, classic elliptic-curve or
// RSA primitives, passkeys/OAuth ECC flows, or disallowed crypto imports in
// application code, configs, generated frontends and manifests.
package main

import (
	"bufio"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type finding struct {
	Path string
	Line int
	Rule string
	Text string
}

var banned = []struct {
	name string
	re   *regexp.Regexp
}{
	{"SHA-256", regexp.MustCompile(`(?i)sha[-_]?256`)},
	{"SHA-1", regexp.MustCompile(`(?i)sha[-_]?1([^0-9a-z]|$)`)},
	{"MD5", regexp.MustCompile(`(?i)\bmd5\b`)},
	{"PBKDF2", regexp.MustCompile(`(?i)pbkdf2`)},
	{"ECDSA/RSA/Ed25519/X25519/ECDH", regexp.MustCompile(`(?i)crypto/(ecdsa|rsa|ed25519|ecdh)|ecdsa|ed25519|x25519|crypto/rsa|crypto/ecdh`)},
	{"ES256/P-256/WebAuthn/WebBotAuth", regexp.MustCompile(`(?i)\b(es256|p-256|p256|webauthn|web auth|web-bot-auth)\b`)},
	{"disallowed x/crypto import", regexp.MustCompile(`golang\.org/x/crypto/(bcrypt|scrypt|curve25519|ed25519|chacha20|blake2|hkdf|sha3)`)},
}

// Directories and generated artifacts that are external toolchains or
// migration documentation are excluded by design. Everything else must pass.
var excludedDirs = map[string]bool{
	".git": true, "node_modules": true, "site": true, "target": true, "dist": true,
	".worktrees": true, "loadtest": true, "test-results": true, "playwright-report": true, "blob-report": true,
}

var allowedFiles = map[string]bool{
	"docs/PQC.md": true, "docs/MIGRATION_V3.md": true, "THIRD_PARTY_NOTICES.md": true,
	"README.md": false, "scripts/checkpq/main.go": true, "scripts/checkpq/main_test.go": true,
}

var allowedExt = map[string]bool{
	".go": true, ".ts": true, ".tsx": true, ".js": true, ".mjs": true, ".cjs": true,
	".json": true, ".yaml": true, ".yml": true, ".sql": true, ".sh": true, ".toml": true,
	".rs": true, ".py": true, ".md": true, ".txt": true, ".html": true, ".css": true,
	".conf": true, ".service": true, ".example": true, "Makefile": true, "Dockerfile": true,
}

func shouldScan(path string, info fs.FileInfo) bool {
	if info.IsDir() {
		return !excludedDirs[info.Name()]
	}
	rel := filepath.ToSlash(path)
	clean := strings.TrimPrefix(rel, "./")
	if allowedFiles[clean] {
		return false
	}
	if strings.HasPrefix(clean, "vendor/") || strings.HasPrefix(clean, "web/widget/dist/") || strings.HasPrefix(clean, "web/dashboard/dist/") || strings.HasPrefix(clean, "packs/") {
		// Generated frontends and packs are scanned by their source/build
		// checks and manifest scan respectively; still scan JS manifests.
		return strings.HasSuffix(clean, ".json") || strings.HasSuffix(clean, ".js") || strings.HasSuffix(clean, ".css") || strings.HasSuffix(clean, ".html")
	}
	if strings.HasPrefix(clean, "third_party/") {
		return false
	}
	ext := filepath.Ext(info.Name())
	if allowedExt[info.Name()] || allowedExt[ext] {
		return true
	}
	return false
}

func main() {
	root, _ := os.Getwd()
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	var findings []finding
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if excludedDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if !shouldScan(rel, info) {
			return nil
		}
		f, ferr := os.Open(p)
		if ferr != nil {
			return ferr
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		line := 0
		for sc.Scan() {
			line++
			text := sc.Text()
			for _, b := range banned {
				if b.re.MatchString(text) {
					findings = append(findings, finding{rel, line, b.name, strings.TrimSpace(text)})
				}
			}
		}
		return sc.Err()
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "checkpq:", err)
		os.Exit(2)
	}
	if len(findings) == 0 {
		fmt.Println("checkpq: no legacy/disallowed crypto references in first-party files")
		return
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Line < findings[j].Line
	})
	for _, f := range findings {
		fmt.Fprintf(os.Stderr, "%s:%d: %s: %s\n", f.Path, f.Line, f.Rule, f.Text)
	}
	fmt.Fprintf(os.Stderr, "checkpq: FAILED (%d findings)\n", len(findings))
	os.Exit(1)
}
