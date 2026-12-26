package useragent

import (
	"strings"
	"testing"
)

func TestGeneratedTokenLists(t *testing.T) {
	if len(crawlerTokens) < 300 || len(automationTokens) < 10 {
		t.Fatalf("generated token lists unexpectedly small: crawlers=%d automation=%d", len(crawlerTokens), len(automationTokens))
	}
	for name, tokens := range map[string][]string{"crawlerTokens": crawlerTokens, "automationTokens": automationTokens} {
		prev := ""
		for _, tok := range tokens {
			if tok == "" || tok != strings.ToLower(strings.TrimSpace(tok)) || strings.ContainsAny(tok, "\n\r\t") {
				t.Fatalf("%s has invalid token %q", name, tok)
			}
			if prev != "" && tok <= prev {
				t.Fatalf("%s not strictly sorted at %q (after %q)", name, tok, prev)
			}
			prev = tok
		}
	}
	for _, tok := range crawlerTokens {
		if len(tok) < 4 || len(tok) > 64 {
			t.Fatalf("token %q outside length bounds", tok)
		}
	}
}
