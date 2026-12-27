package installseed

import "github.com/vaproh/verity/internal/pq"

func hmacSHA3ForTest(key []byte, msg string) []byte { return pq.MACBytes(key, msg) }
