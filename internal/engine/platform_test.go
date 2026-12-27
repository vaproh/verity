package engine

import (
	"context"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/token"
)

func TestAccountHashEdgeSignerAndTokenIP(t *testing.T) {
	env := newTestEnv(t)
	f := env.newSite(domain.DefaultSiteConfig())

	h1 := env.eng.AccountHash(f.site.ID, "user@example.com")
	h2 := env.eng.AccountHash(f.site.ID, "user@example.com")
	if h1 == "" || h1 != h2 {
		t.Fatalf("AccountHash must be deterministic: %q vs %q", h1, h2)
	}
	if h1 == "user@example.com" {
		t.Fatal("AccountHash must not be the plaintext account id")
	}
	if other := env.eng.AccountHash(f.site.ID, "other@example.com"); other == h1 {
		t.Fatal("different account ids must hash differently")
	}
	if otherSite := env.eng.AccountHash("site_other", "user@example.com"); otherSite == h1 {
		t.Fatal("AccountHash must be site-scoped")
	}

	s1, err := env.eng.EdgeSigner(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s2, err := env.eng.EdgeSigner(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s1.PublicKey() == "" || s1.PublicKey() != s2.PublicKey() {
		t.Fatal("edge signer must persist and be reused")
	}
	if _, err := env.store.GetMeta(context.Background(), "edge_signing_seed"); err != nil {
		t.Fatalf("edge signing seed must be stored in meta: %v", err)
	}
	msg := []byte("edge_payload")
	sig, err := s1.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := pq.VerifyEdgeSignature(s1.PublicKey(), msg, sig); err != nil {
		t.Fatalf("edge signature did not verify: %v", err)
	}

	exact := &domain.VerificationToken{
		BindRemoteIP: "exact",
		RemoteIPHash: token.HMAC(env.eng.seed.Key("remoteip-bind/v1"), "ipbind:exact:203.0.113.5"),
	}
	if !env.eng.VerifyTokenIP(exact, "203.0.113.5") {
		t.Fatal("exact bind should match")
	}
	if env.eng.VerifyTokenIP(exact, "203.0.113.6") || env.eng.VerifyTokenIP(exact, "") {
		t.Fatal("exact bind should reject mismatched or empty IP")
	}
	off := &domain.VerificationToken{BindRemoteIP: "off"}
	if !env.eng.VerifyTokenIP(off, "") {
		t.Fatal("unbound token should pass")
	}
	subnet := &domain.VerificationToken{
		BindRemoteIP: "subnet",
		RemoteIPHash: token.HMAC(env.eng.seed.Key("remoteip-bind/v1"), "ipbind:subnet:"+prefixBucket("2001:db8::1")),
	}
	if !env.eng.VerifyTokenIP(subnet, "2001:db8::2") {
		t.Fatal("subnet bind should match within /64")
	}
	if env.eng.VerifyTokenIP(subnet, "2001:db8:1::1") {
		t.Fatal("subnet bind should reject another /64")
	}
}
