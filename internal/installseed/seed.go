// Package installseed derives per-installation keys, opaque route aliases and
// storage tags from the persistent server secret of one Verity database.
//
// Derivation is deterministic: the same master always yields the same values,
// so aliases and storage tags survive restarts. It is not a source of secrecy
// or randomness; use crypto/rand for unpredictable values such as tokens and
// IDs. Every label is domain-separated and versioned (v3) through internal/pq.
package installseed

import (
	"encoding/base32"
	"errors"
	"strings"

	"github.com/vaproh/verity/internal/pq"
)

const (
	minMasterBytes = 32
	aliasChars     = 12
	storageTagLen  = 8
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Seed derives domain-separated values from a per-installation master secret.
type Seed struct {
	master []byte
}

// New returns a Seed backed by a copy of master. The master must be at least
// 32 bytes; v3 installations use a 64-byte random secret.
func New(master []byte) (*Seed, error) {
	if len(master) < minMasterBytes {
		return nil, errors.New("installseed: master secret must be at least 32 bytes")
	}
	cp := make([]byte, len(master))
	copy(cp, master)
	return &Seed{master: cp}, nil
}

// Derive returns the 64-byte HMAC-SHA3-512 of "verity/v3/"+label keyed by the
// master secret.
func (s *Seed) Derive(label string) []byte {
	if s == nil || len(s.master) < minMasterBytes {
		return nil
	}
	return pq.Derive(s.master, label)
}

// Key is an alias of Derive for use as a purpose-specific key.
func (s *Seed) Key(label string) []byte { return s.Derive(label) }

func (s *Seed) token(label string, n int) string {
	b := s.Derive(label)
	if len(b) == 0 {
		return ""
	}
	out := strings.ToLower(b32.EncodeToString(b))
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Alias returns the deterministic per-installation route alias.
func (s *Seed) Alias() string { return s.token("route-alias/v1", aliasChars) }

// StorageTag returns the deterministic per-installation client storage namespace.
func (s *Seed) StorageTag() string { return s.token("storage/v1", storageTagLen) }
