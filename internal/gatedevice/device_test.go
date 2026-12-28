package gatedevice

import (
	"strings"
	"testing"
	"time"
)

const testSecret = "device-test-secret-0123456789-abcdef"

func TestSignVerify(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p := Payload{ID: "dev_abc", Host: "media.example.com", Label: "Pixel", Exp: now.Add(time.Hour).Unix(), Mode: "url"}
	tok, err := Sign(testSecret, p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "vd_") {
		t.Fatalf("token = %q", tok)
	}
	got, ok := Verify(testSecret, tok, now)
	if !ok || got != p {
		t.Fatalf("verify = %+v, %v", got, ok)
	}
	if _, ok := Verify(testSecret, tok, now.Add(2*time.Hour)); ok {
		t.Fatal("expired token accepted")
	}
	if _, ok := Verify("another-secret-that-is-long-enough-123456", tok, now); ok {
		t.Fatal("wrong secret accepted")
	}
	parts := strings.SplitN(tok, ".", 2)
	tampered, _ := Sign(testSecret, Payload{ID: "dev_other", Host: "x", Label: "x", Exp: p.Exp, Mode: "url"})
	if _, ok := Verify(testSecret, parts[0]+"."+strings.SplitN(tampered, ".", 2)[1], now); ok {
		t.Fatal("mismatched payload/signature accepted")
	}
	if _, err := Sign("short", p); err == nil {
		t.Fatal("short secret accepted")
	}
	if got := Credential("Media.Example.com", tok, "url"); got != "https://media.example.com/d/"+tok+"/" {
		t.Fatalf("credential = %q", got)
	}
	if got := Credential("media.example.com", tok, "header"); got != tok {
		t.Fatalf("header credential = %q", got)
	}
}

func TestRequestHost(t *testing.T) {
	for in, want := range map[string]string{
		"Media.Example.com:443": "media.example.com",
		"media.example.com":     "media.example.com",
		"[2001:db8::1]:443":     "2001:db8::1",
		"":                      "",
	} {
		if got := RequestHost(in); got != want {
			t.Errorf("RequestHost(%q) = %q, want %q", in, got, want)
		}
	}
}
