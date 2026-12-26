package installseed

import (
	"crypto/hmac"
	"crypto/sha256"
)

func hmacSHA256ForTest(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}
