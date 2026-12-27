package engine

import (
	"context"
	"github.com/vaproh/verity/internal/providers"
	"io"
	"log/slog"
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

func TestV2DatabaseMigratesToV3OnEngineStart(t *testing.T) {
	env := hardenedEnv(t)
	cfg := domain.DefaultSiteConfig()
	f := env.newSite(cfg)
	// Simulate a v2 database: legacy secret marker, active key, session, admin hash.
	ctx := context.Background()
	if err := env.store.SetMeta(ctx, "server_secret", "b2xkLXNlY3JldC1zdGFydC10aGVyZS0zMi1ieXRlcyE"); err != nil {
		t.Fatal(err)
	}
	if err := env.store.SetMeta(ctx, "admin_password_hash", "legacy-hash"); err != nil {
		t.Fatal(err)
	}
	if err := env.store.SetMeta(ctx, "crypto_version", "2"); err != nil {
		t.Fatal(err)
	}
	// Rebuild the engine against the same store; New must rotate secret and revoke keys.
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	reg := providers.NewRegistry()
	for _, typ := range []string{domain.ProviderPoW, domain.ProviderArithmetic, domain.ProviderImage, domain.ProviderText, domain.ProviderAudio} {
		reg.MustRegister(&stubProvider{typ: typ})
	}
	eng, err := New(ctx, env.cfg, env.store, reg, nil, quiet)
	if err != nil {
		t.Fatalf("migrate engine: %v", err)
	}
	defer eng.Close()
	if v, err := env.store.GetMeta(ctx, "crypto_version"); err != nil || v != "3" {
		t.Fatalf("crypto_version = %q %v, want 3", v, err)
	}
	keys, err := env.store.ListKeys(ctx, f.site.ID)
	if err != nil || len(keys) != 1 || keys[0].RevokedAt == nil {
		t.Fatalf("legacy site key not revoked: %+v %v", keys, err)
	}
	if _, err := env.store.GetMeta(ctx, "admin_password_hash"); err == nil {
		t.Fatal("legacy admin hash survived migration")
	}
}
