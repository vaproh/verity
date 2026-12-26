// Package installseed derives per-installation keys, opaque route aliases and
// storage tags from the persistent server secret of one Verity database.
//
// Derivation is deterministic: the same master always yields the same values,
// so aliases and storage tags survive restarts and are stable identifiers for
// one installation. It is not a source of secrecy or randomness; use
// crypto/rand for unpredictable values such as tokens and IDs. Every label is
// domain-separated and versioned (v1); changing a construction requires a new
// label version so existing values can be rotated without collision.
package installseed

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"strings"
)

const (
	minMasterBytes = 16
	aliasChars     = 12
	storageTagLen  = 8
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// Seed derives domain-separated values from a per-installation master secret.
// It is safe for concurrent use.
type Seed struct {
	master []byte
}

// New returns a Seed backed by a copy of master. The master must be at least
// 16 bytes; it is typically the random server_secret loaded from storage.
func New(master []byte) (*Seed, error) {
	if len(master) < minMasterBytes {
		return nil, errors.New("installseed: master secret must be at least 16 bytes")
	}
	cp := make([]byte, len(master))
	copy(cp, master)
	return &Seed{master: cp}, nil
}

// Derive returns the 32-byte HMAC-SHA256 of "verity/v2/"+label keyed by the
// master secret. The same label always produces the same bytes; different
// labels are independent subkeys.
func (s *Seed) Derive(label string) []byte {
	if s == nil || len(s.master) < minMasterBytes {
		return nil
	}
	m := hmac.New(sha256.New, s.master)
	_, _ = m.Write([]byte("verity/v2/" + label))
	return m.Sum(nil)
}

// Key is an alias of Derive for use as a purpose-specific HMAC key.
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

// Alias returns the deterministic per-installation route alias: 12 lowercase
// base32 characters derived from "route-alias/v1". It is public and only a
// convenience/obscurity layer, never an access control boundary.
func (s *Seed) Alias() string { return s.token("route-alias/v1", aliasChars) }

// StorageTag returns the deterministic per-installation client storage
// namespace: 8 lowercase base32 characters derived from "storage/v1". It lets
// the widget keep localStorage values separate across installations.
func (s *Seed) StorageTag() string { return s.token("storage/v1", storageTagLen) }
