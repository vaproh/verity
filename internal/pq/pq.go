// Package pq is Verity's post-quantum cryptography facade. All first-party
// hashing, MACs, key derivation, password hashing and proof of work go through
// this package so the primitives stay in one auditable place.
package pq

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Labels namespace every per-installation derivation. Bump the version when a
// construction changes so old values rotate without collision.
const labelPrefix = "verity/v3/"

// HashBytes returns the SHA3-512 digest of b.
func HashBytes(b []byte) []byte {
	sum := sha3.Sum512(b)
	return sum[:]
}

// Hash returns the lowercase hex SHA3-512 digest of s.
func Hash(s string) string { return hex.EncodeToString(HashBytes([]byte(s))) }

// MACBytes returns HMAC-SHA3-512(secret, msg).
func MACBytes(secret []byte, msg string) []byte {
	m := hmac.New(func() hash.Hash { return sha3.New512() }, secret)
	_, _ = m.Write([]byte(msg))
	return m.Sum(nil)
}

// MAC returns the lowercase hex HMAC-SHA3-512 value.
func MAC(secret []byte, msg string) string { return hex.EncodeToString(MACBytes(secret, msg)) }

// Equal reports whether two byte slices are equal in constant time.
func Equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// Derive returns a 64-byte installation subkey for label using HMAC-SHA3-512.
func Derive(master []byte, label string) []byte { return MACBytes(master, labelPrefix+label) }

// SHAKE256 returns n bytes of SHAKE256 output for domain-separated input.
func SHAKE256(parts ...string) []byte {
	h := sha3.NewSHAKE256()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
	}
	out := make([]byte, 32)
	_, _ = h.Read(out)
	return out
}

// RandomBytes returns n cryptographically random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("pq: random: %w", err)
	}
	return b, nil
}

// Random returns n random bytes as unpadded base64url.
func Random(n int) (string, error) {
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// --- Argon2id password hashing (PHC string format) ---

const (
	passwordMemoryKiB = 64 * 1024
	passwordTime      = 3
	passwordThreads   = 2
	passwordSaltBytes = 16
	passwordKeyBytes  = 32
)

// HashPassword encodes a password as a PHC Argon2id string.
func HashPassword(password string) (string, error) {
	return HashPasswordParams(password, passwordMemoryKiB, passwordTime, passwordThreads)
}

// HashPasswordParams is HashPassword with explicit cost parameters (tests use
// low values; production always calls HashPassword).
func HashPasswordParams(password string, memoryKiB, time uint32, threads uint8) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	if memoryKiB < 1024 || time < 1 || time > 10 || threads < 1 || threads > 8 {
		return "", errors.New("pq: invalid argon2id parameters")
	}
	salt, err := RandomBytes(passwordSaltBytes)
	if err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, time, memoryKiB, threads, passwordKeyBytes)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, memoryKiB, time, threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// ValidPasswordHash reports whether encoded is an Argon2id PHC string with
// parameters inside the accepted range.
func ValidPasswordHash(encoded string) bool {
	_, err := parsePasswordHash(encoded)
	return err == nil
}

type passwordParams struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	key     []byte
}

func parsePasswordHash(encoded string) (*passwordParams, error) {
	parts := strings.Split(encoded, "$")
	// "", argon2id, v=19, m=...,t=...,p=..., salt, key
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return nil, errors.New("not an argon2id PHC string")
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return nil, errors.New("unsupported argon2 version")
	}
	var m uint32
	var t uint32
	var p uint32
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return nil, errors.New("invalid argon2 parameters")
	}
	if m < 1024 || m > 1024*1024 || t < 1 || t > 10 || p < 1 || p > 8 {
		return nil, errors.New("argon2 parameters out of range")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return nil, errors.New("invalid argon2 salt")
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(key) < 16 || len(key) > 128 {
		return nil, errors.New("invalid argon2 key")
	}
	return &passwordParams{memory: m, time: t, threads: uint8(p), salt: salt, key: key}, nil
}

// VerifyPassword checks password against a PHC Argon2id string in constant time.
func VerifyPassword(encoded, password string) bool {
	params, err := parsePasswordHash(encoded)
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), params.salt, params.time, params.memory, params.threads, uint32(len(params.key)))
	return subtle.ConstantTimeCompare(got, params.key) == 1
}
