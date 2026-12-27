package pq

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"runtime"
	"strconv"
	"sync/atomic"

	"golang.org/x/crypto/argon2"
)

// PoWAlgorithm is the public proof-of-work algorithm identifier. Difficulty is
// the Argon2id memory-cost exponent (more difficulty = more memory and CPU per
// proof), not a search for leading zero bits.
const PoWAlgorithm = "argon2id-memory-bound-v1"

const (
	PoWMinDifficulty = 4 // 1 MiB
	PoWMaxDifficulty = 12
	PoWTime          = 2
	PoWThreads       = 1
	PoWKeyLen        = 32
	PoWMaxConcurrent = 4
)

var powSlots = make(chan struct{}, maxConcurrentProofs())

func maxConcurrentProofs() int {
	n := runtime.NumCPU() / 2
	if n < 1 {
		n = 1
	}
	if n > PoWMaxConcurrent {
		n = PoWMaxConcurrent
	}
	return n
}

// PowMemoryKiB returns the Argon2id memory requirement for a difficulty
// exponent: 1 MiB at 4, 16 MiB at 8, 64 MiB at 10, 256 MiB at 12.
func PowMemoryKiB(difficulty int) uint32 {
	if difficulty < PoWMinDifficulty {
		difficulty = PoWMinDifficulty
	}
	if difficulty > PoWMaxDifficulty {
		difficulty = PoWMaxDifficulty
	}
	return 1024 << uint(difficulty-PoWMinDifficulty)
}

// PowSalt derives the per-binding 16-byte Argon2id salt with SHAKE256.
func PowSalt(binding string) []byte {
	return SHAKE256("verity/v3/pow-salt:", binding)[:16]
}

// PowDigest computes the raw 32-byte Argon2id proof for message/binding.
func PowDigest(message, binding string, difficulty int) []byte {
	return argon2.IDKey([]byte(message), PowSalt(binding), PoWTime, PowMemoryKiB(difficulty), PoWThreads, PoWKeyLen)
}

// PowNonce derives the decimal proof string from the Argon2id output.
func PowNonce(digest []byte) string {
	return strconv.FormatUint(binary.BigEndian.Uint64(digest[:8]), 10)
}

// VerifyPow recomputes the proof and compares nonce in constant time. It
// acquires a bounded verification slot so Argon2id memory cannot be exhausted
// by concurrent requests.
func VerifyPow(ctx context.Context, message, binding string, difficulty int, nonce string) (bool, error) {
	if difficulty < PoWMinDifficulty || difficulty > PoWMaxDifficulty {
		return false, errors.New("pq: difficulty out of range")
	}
	if len(nonce) == 0 || len(nonce) > 20 {
		return false, nil
	}
	slot := atomic.AddInt32(&powActive, 1)
	defer atomic.AddInt32(&powActive, -1)
	_ = slot
	select {
	case powSlots <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-powSlots }()
	want := PowNonce(PowDigest(message, binding, difficulty))
	return subtle.ConstantTimeCompare([]byte(want), []byte(nonce)) == 1, nil
}

// PowActive reports how many proof verifications are currently running (metrics/tests).
func PowActive() int32 { return atomic.LoadInt32(&powActive) }

var powActive int32
