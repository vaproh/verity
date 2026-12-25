// Package token generates opaque, cryptographically random identifiers and
// hashes secrets before they are persisted.
package token

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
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

	VerifyBytes  = 32 // 256 bits
	SecretBytes  = 32
	PublicBytes  = 16
	SessionBytes = 24
	IDBytes      = 12

	pbkdf2Iterations = 600_000
	pbkdf2KeyLen     = 32
	pbkdf2SaltBytes  = 16
)

// Random returns n random bytes encoded as unpadded base64url.
func Random(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// NewID returns prefix + "_" + n random bytes (base64url). It panics only if
// the operating system CSPRNG fails, which is unrecoverable.
func NewID(prefix string, n int) string {
	v, err := Random(n)
	if err != nil {
		panic(err)
	}
	return prefix + "_" + v
}

// Hash returns the lowercase hex SHA-256 of s.
func Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// HMAC returns the hex HMAC-SHA256 of s using secret.
func HMAC(secret []byte, s string) string {
	m := hmac.New(sha256.New, secret)
	_, _ = m.Write([]byte(s))
	return hex.EncodeToString(m.Sum(nil))
}

// NewVerificationToken returns a fresh vfy_ token (256 bits) and its hash.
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

// NewKeyPair creates a site key pair: a public lookup key, a secret key and
// the hash of the secret key (the only part that is stored).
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

// HashPassword encodes a password as pbkdf2-sha256$iterations$salt$hash.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	salt := make([]byte, pbkdf2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, pbkdf2KeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks password against an encoded hash in constant time
// (relative to the derived key comparison).
func VerifyPassword(encoded, password string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1000 || iter > 5_000_000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ConstantTimeEqual compares two strings without leaking length-independent timing.
func ConstantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
