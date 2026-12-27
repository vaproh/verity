// Package geoip provides an optional offline CIDR-to-country/ASN lookup loaded
// from a local CSV file (cidr,country,asn). Verity never performs external
// lookups on the request path.
package geoip

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

type entry struct {
	prefix  netip.Prefix
	country string
	asn     string
}

// DB is an immutable offline GeoIP/ASN table.
type DB struct{ entries []entry }

// LoadCSV reads lines of "cidr,country,asn" (header/comment lines ignored).
func LoadCSV(path string) (*DB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	db := &DB{}
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		parts := strings.Split(text, ",")
		if len(parts) < 2 {
			return nil, fmt.Errorf("geoip: line %d: expected cidr,country[,asn]", line)
		}
		p, err := netip.ParsePrefix(strings.TrimSpace(parts[0]))
		if err != nil {
			return nil, fmt.Errorf("geoip: line %d: %w", line, err)
		}
		e := entry{prefix: p.Masked(), country: strings.ToUpper(strings.TrimSpace(parts[1]))}
		if len(parts) > 2 {
			e.asn = strings.TrimSpace(parts[2])
		}
		db.entries = append(db.entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return db, nil
}

// Lookup returns the most specific matching country and ASN, or empty strings.
func (d *DB) Lookup(ip string) (country, asn string) {
	if d == nil {
		return "", ""
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return "", ""
	}
	bits := -1
	for _, e := range d.entries {
		if e.prefix.Contains(addr) && e.prefix.Bits() > bits {
			bits = e.prefix.Bits()
			country, asn = e.country, e.asn
		}
	}
	return country, asn
}
