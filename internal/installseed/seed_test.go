package installseed

import (
	"bytes"
	"regexp"
	"testing"
)

func mustSeed(t *testing.T, master []byte) *Seed {
	t.Helper()
	s, err := New(master)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestDeterministicAcrossInstances(t *testing.T) {
	master := bytes.Repeat([]byte{0x42}, 64)
	a := mustSeed(t, master)
	b := mustSeed(t, append([]byte(nil), master...))
	if !bytes.Equal(a.Derive("x"), b.Derive("x")) {
		t.Fatal("Derive not deterministic across instances")
	}
	if a.Alias() != b.Alias() || a.StorageTag() != b.StorageTag() {
		t.Fatalf("identifiers differ: alias %q/%q tag %q/%q", a.Alias(), b.Alias(), a.StorageTag(), b.StorageTag())
	}
}

func TestDiffersWithDifferentMaster(t *testing.T) {
	a := mustSeed(t, bytes.Repeat([]byte{1}, 64))
	b := mustSeed(t, bytes.Repeat([]byte{2}, 64))
	if bytes.Equal(a.Derive("x"), b.Derive("x")) {
		t.Fatal("different masters produced same derivation")
	}
	if a.Alias() == b.Alias() {
		t.Fatal("different masters produced same alias")
	}
	if a.StorageTag() == b.StorageTag() {
		t.Fatal("different masters produced same storage tag")
	}
}

func TestLabelSeparationAndVersionPrefix(t *testing.T) {
	s := mustSeed(t, bytes.Repeat([]byte{7}, 64))
	if bytes.Equal(s.Derive("a"), s.Derive("b")) {
		t.Fatal("distinct labels collided")
	}
	if len(s.Derive("a")) != 64 {
		t.Fatalf("Derive length = %d, want 64", len(s.Derive("a")))
	}
	// Key is the same derivation as Derive.
	if !bytes.Equal(s.Key("a"), s.Derive("a")) {
		t.Fatal("Key differs from Derive")
	}
	want := hmacSHA3ForTest(s.master, "verity/v3/a")
	if !bytes.Equal(s.Derive("a"), want) {
		t.Fatal("Derive is not HMAC-SHA3-512(master, \"verity/v3/\"+label)")
	}
}

func TestAliasAndStorageTagFormat(t *testing.T) {
	s := mustSeed(t, bytes.Repeat([]byte{9}, 48))
	aliasRe := regexp.MustCompile(`^[a-z2-7]{12}$`)
	tagRe := regexp.MustCompile(`^[a-z2-7]{8}$`)
	if !aliasRe.MatchString(s.Alias()) {
		t.Fatalf("alias %q does not match %s", s.Alias(), aliasRe)
	}
	if !tagRe.MatchString(s.StorageTag()) {
		t.Fatalf("storage tag %q does not match %s", s.StorageTag(), tagRe)
	}
	if len(s.Alias()) < 12 {
		t.Fatalf("alias too short: %q", s.Alias())
	}
}

func TestNewRejectsInvalidSeed(t *testing.T) {
	for _, n := range []int{0, 1, 15, 31} {
		if _, err := New(make([]byte, n)); err == nil {
			t.Fatalf("New accepted %d bytes", n)
		}
	}
	if _, err := New(nil); err == nil {
		t.Fatal("New accepted nil")
	}
}

func TestNewCopiesMaster(t *testing.T) {
	master := bytes.Repeat([]byte{3}, 64)
	s := mustSeed(t, master)
	before := s.Derive("x")
	for i := range master {
		master[i] = 0
	}
	if !bytes.Equal(before, s.Derive("x")) {
		t.Fatal("mutating caller slice changed derived output")
	}
}

func TestNilSeedDoesNotPanic(t *testing.T) {
	var s *Seed
	if s.Derive("x") != nil || s.Key("x") != nil || s.Alias() != "" || s.StorageTag() != "" {
		t.Fatal("nil seed returned non-zero values")
	}
	var empty Seed
	if empty.Derive("x") != nil || empty.Alias() != "" || empty.StorageTag() != "" {
		t.Fatal("zero seed returned non-zero values")
	}
}

func BenchmarkDerive(b *testing.B) {
	s, err := New(bytes.Repeat([]byte{5}, 64))
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		_ = s.Derive("ip-hash/v1")
	}
}
