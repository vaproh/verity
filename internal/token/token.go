// Package token generates opaque, cryptographically random identifiers and
// hashes secrets before they are persisted. All primitives come from internal/pq.
package token

import (
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/vaproh/verity/internal/pq"
)

const (
	PrefixVerify  = "vfy"
	PrefixPublic  = "pub"
	PrefixSecret  = "vsk"
	PrefixSession = "ses"
	PrefixSite    = "site"
	PrefixKey     = "key"
	PrefixChall   = "chl"
	PrefixAsset   = "ast"
	PrefixTokenID = "tok"

	VerifyBytes  = 48 // 384-bit ephemeral tokens
	SecretBytes  = 64 // 512-bit long-lived secret keys
	PublicBytes  = 20
	SessionBytes = 36
	IDBytes      = 16
)

// Random returns n random bytes encoded as unpadded base64url.
func Random(n int) (string, error) { return pq.Random(n) }

// NewID returns prefix + "_" + n random bytes (base64url). It panics only if
// the operating system CSPRNG fails, which is unrecoverable.
func NewID(prefix string, n int) string {
	v, err := Random(n)
	if err != nil {
		panic(err)
	}
	return prefix + "_" + v
}

// Hash returns the lowercase hex SHA3-512 of s.
func Hash(s string) string { return pq.Hash(s) }

// HMAC returns the hex HMAC-SHA3-512 of s using secret.
func HMAC(secret []byte, s string) string { return pq.MAC(secret, s) }

// NewVerificationToken returns a fresh vfy_ token and its hash.
func NewVerificationToken() (plain, hash string, err error) {
	r, err := Random(VerifyBytes)
	if err != nil {
		return "", "", err
	}
	plain = PrefixVerify + "_" + r
	return plain, Hash(plain), nil
}

// NewSessionToken returns a fresh ses_ session token and its hash.
func NewSessionToken() (plain, hash string, err error) {
	r, err := Random(SessionBytes)
	if err != nil {
		return "", "", err
	}
	plain = PrefixSession + "_" + r
	return plain, Hash(plain), nil
}

// NewKeyPair creates a site key pair: public lookup key, secret key and the
// hash of the secret key (the only part that is stored).
func NewKeyPair() (kp KeyPair, err error) {
	pub, err := Random(PublicBytes)
	if err != nil {
		return kp, err
	}
	sec, err := Random(SecretBytes)
	if err != nil {
		return kp, err
	}
	kp.KeyID = NewID(PrefixKey, IDBytes)
	kp.PublicKey = PrefixPublic + "_" + pub
	kp.SecretKey = PrefixSecret + "_" + sec
	kp.SecretHash = Hash(kp.SecretKey)
	return kp, nil
}

// KeyPair is a freshly generated site key pair.
type KeyPair struct {
	KeyID      string
	PublicKey  string
	SecretKey  string
	SecretHash string
}

// HashPassword encodes a password as a PHC Argon2id string.
func HashPassword(password string) (string, error) { return pq.HashPassword(password) }

// VerifyPassword checks password against an encoded Argon2id hash in constant time.
func VerifyPassword(encoded, password string) bool { return pq.VerifyPassword(encoded, password) }

// ConstantTimeEqual compares two strings without leaking length-independent timing.
func ConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

var _ = errors.New
var _ = fmt.Sprintf
