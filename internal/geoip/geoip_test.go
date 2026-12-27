package geoip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadLookup(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "geo.csv")
	content := "# cidr,country,asn\n198.51.100.0/24,US,AS64500\n198.51.100.0/28,DE,AS64501\n203.0.113.0/24,JP,\n"
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := LoadCSV(p)
	if err != nil {
		t.Fatal(err)
	}
	if c, a := db.Lookup("198.51.100.10"); c != "DE" || a != "AS64501" {
		t.Fatalf("most specific lookup = %q %q", c, a)
	}
	if c, a := db.Lookup("198.51.100.100"); c != "US" || a != "AS64500" {
		t.Fatalf("prefix lookup = %q %q", c, a)
	}
	if c, a := db.Lookup("203.0.113.5"); c != "JP" || a != "" {
		t.Fatalf("no-asn lookup = %q %q", c, a)
	}
	if c, _ := db.Lookup("192.0.2.1"); c != "" {
		t.Fatal("unknown IP matched")
	}
	var nilDB *DB
	if c, a := nilDB.Lookup("198.51.100.1"); c != "" || a != "" {
		t.Fatal("nil db returned data")
	}
}
