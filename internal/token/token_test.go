package token

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestRandomAndIDs(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		v, err := Random(24)
		if err != nil {
			t.Fatal(err)
		}
		if seen[v] {
			t.Fatalf("duplicate random value %q", v)
		}
		seen[v] = true
		raw, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil || len(raw) != 24 {
			t.Fatalf("random value is not 24 raw bytes: %v %d", err, len(raw))
		}
		id := NewID(PrefixChall, 16)
		if !strings.HasPrefix(id, "chl_") || len(id) < 20 {
			t.Fatalf("unexpected id format %q", id)
		}
	}
}

func TestVerificationTokenHas256BitsOfRandomness(t *testing.T) {
	plain, hash, err := NewVerificationToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "vfy_") {
		t.Fatalf("missing vfy_ prefix: %q", plain)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(plain, "vfy_"))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 32 {
		t.Fatalf("verification token carries only %d bits", len(raw)*8)
	}
	if hash != Hash(plain) || len(hash) != 128 {
		t.Fatalf("hash mismatch or wrong length: %q", hash)
	}
	if strings.Contains(hash, plain) {
		t.Fatal("hash must not contain the plain token")
	}
	plain2, hash2, _ := NewVerificationToken()
	if plain == plain2 || hash == hash2 {
		t.Fatal("tokens must be unique")
	}
}

func TestKeyPairAndSessionTokens(t *testing.T) {
	kp, err := NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(kp.PublicKey, "pub_") || !strings.HasPrefix(kp.SecretKey, "vsk_") || !strings.HasPrefix(kp.KeyID, "key_") {
		t.Fatalf("bad key formats: %+v", kp)
	}
	if kp.SecretHash != Hash(kp.SecretKey) || kp.SecretHash == kp.SecretKey {
		t.Fatal("secret must be stored as a hash only")
	}
	if len(kp.SecretHash) != 128 {
		t.Fatalf("unexpected hash length %d", len(kp.SecretHash))
	}
	plain, hash, err := NewSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "ses_") || hash != Hash(plain) {
		t.Fatal("bad session token")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(plain, "ses_"))
	if len(raw) != 36 {
		t.Fatalf("session token should be 36 bytes, got %d", len(raw))
	}
}

func TestPasswordHashing(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$") {
		t.Fatalf("unexpected hash format %q", hash)
	}
	if strings.Contains(hash, "correct horse") {
		t.Fatal("hash must not contain the password")
	}
	if !VerifyPassword(hash, "correct horse battery staple") {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(hash, "wrong password") {
		t.Fatal("wrong password accepted")
	}
	if VerifyPassword(hash, "") {
		t.Fatal("empty password accepted")
	}
	// The same password hashes differently because of the random salt.
	hash2, _ := HashPassword("correct horse battery staple")
	if hash == hash2 {
		t.Fatal("hashes must use a random salt")
	}
	if !VerifyPassword(hash2, "correct horse battery staple") {
		t.Fatal("second hash does not verify")
	}
	// Malformed encodings never verify and never panic.
	for _, bad := range []string{"", "plain", "$argon2id$v=19$m=abc,t=1,p=1$x$y", "$argon2id$v=19$m=65536,t=3,p=1$!!!$!!!", "$argon2id$v=19$m=100,t=1,p=1$c2FsdA$", "bcrypt$10$x$y"} {
		if VerifyPassword(bad, "anything") {
			t.Fatalf("malformed hash %q verified", bad)
		}
	}
	if _, err := HashPassword(""); err == nil {
		t.Fatal("empty password should be rejected")
	}
}

func TestHashHMACAndConstantTimeEqual(t *testing.T) {
	if Hash("abc") == Hash("abd") || len(Hash("abc")) != 128 {
		t.Fatal("SHA3-512 hash looks wrong")
	}
	a := HMAC([]byte("secret"), "data")
	b := HMAC([]byte("secret"), "data")
	c := HMAC([]byte("other"), "data")
	if a != b || a == c {
		t.Fatal("HMAC is not deterministic/keyed")
	}
	if !ConstantTimeEqual("abc", "abc") || ConstantTimeEqual("abc", "abd") || ConstantTimeEqual("abc", "ab") {
		t.Fatal("ConstantTimeEqual misbehaves")
	}
}
