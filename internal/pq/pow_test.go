package pq

import (
	"context"
	"testing"
)

func TestPowMemoryMappingAndVerify(t *testing.T) {
	if PowMemoryKiB(4) != 1024 || PowMemoryKiB(8) != 16*1024 || PowMemoryKiB(12) != 256*1024 {
		t.Fatalf("unexpected memory map: %d %d %d", PowMemoryKiB(4), PowMemoryKiB(8), PowMemoryKiB(12))
	}
	if PowMemoryKiB(0) != 1024 || PowMemoryKiB(99) != 256*1024 {
		t.Fatal("difficulty clamp failed")
	}
	msg, binding := "verity-pow-v3:challenge:session:1700000000", "challenge:session"
	digest := PowDigest(msg, binding, 4)
	nonce := PowNonce(digest)
	ok, err := VerifyPow(context.Background(), msg, binding, 4, nonce)
	if err != nil || !ok {
		t.Fatalf("valid proof rejected: %v %v", ok, err)
	}
	ok, _ = VerifyPow(context.Background(), msg, binding, 4, nonce+"1")
	if ok {
		t.Fatal("tampered proof accepted")
	}
	ok, _ = VerifyPow(context.Background(), msg, binding, 5, nonce)
	if ok {
		t.Fatal("proof for lower difficulty accepted")
	}
	ok, _ = VerifyPow(context.Background(), msg, "other:binding", 4, nonce)
	if ok {
		t.Fatal("proof for other binding accepted")
	}
	if _, err := VerifyPow(context.Background(), msg, binding, 3, nonce); err == nil {
		t.Fatal("difficulty below minimum accepted")
	}
	if PowNonce(PowSalt("x")[:8]) == "" {
		t.Fatal("empty nonce")
	}
}

func TestSHA3Vector(t *testing.T) {
	// NIST SHA3-512("abc") vector.
	const want = "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
	if got := Hash("abc"); got != want {
		t.Fatalf("SHA3-512 vector mismatch: %s", got)
	}
}
