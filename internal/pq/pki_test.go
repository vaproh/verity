package pq

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"
)

func TestMLDSAPKIFilesAndTLS(t *testing.T) {
	dir := t.TempDir()
	paths, err := GenerateMLDSAFiles(dir, []string{"localhost"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, err := os.ReadFile(paths.CertPath)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no cert pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.SignatureAlgorithm != x509.MLDSA87 || cert.PublicKeyAlgorithm != x509.MLDSA {
		t.Fatalf("leaf algorithms = %v/%v, want ML-DSA-87 RS signature and ML-DSA key", cert.SignatureAlgorithm, cert.PublicKeyAlgorithm)
	}
	if _, ok := cert.PublicKey.(interface{ Bytes() []byte }); !ok {
		t.Fatalf("leaf public key type %T is not ML-DSA", cert.PublicKey)
	}
	caPEM, _ := os.ReadFile(paths.CAPath)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("CA not added to pool")
	}
	keyPEM, _ := os.ReadFile(paths.KeyPath)
	cert2, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert2},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			_ = c.(*tls.Conn).Handshake()
		}
	}()
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.MLKEM1024}})
	if err != nil {
		t.Fatalf("ML-DSA TLS dial failed: %v", err)
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if st.CurveID != tls.MLKEM1024 {
		t.Fatalf("negotiated curve = %v, want MLKEM1024", st.CurveID)
	}
	// Go's TLS 1.3 stack negotiates the cipher from the client list; the strict
	// AES-256-GCM-only profile is enforced by the external OpenSSL terminator.
	if st.CipherSuite == 0 {
		t.Fatal("no cipher negotiated")
	}
}

func TestEdgeSignerAndPasswordParams(t *testing.T) {
	s, seed, err := NewRandomEdgeSigner()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewEdgeSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	if s.PublicKey() != s2.PublicKey() {
		t.Fatal("public key not deterministic from seed")
	}
	sig, err := s.Sign([]byte("claims"))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEdgeSignature(s.PublicKey(), []byte("claims"), sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := VerifyEdgeSignature(s.PublicKey(), []byte("other"), sig); err == nil {
		t.Fatal("tampered message verified")
	}
	hash, err := HashPasswordParams("correct horse", 4096, 1, 1)
	if err != nil || !VerifyPassword(hash, "correct horse") || VerifyPassword(hash, "wrong") {
		t.Fatalf("argon2id password verify failed: %v %q", err, hash)
	}
	if ValidPasswordHash("legacy$notargon2$1$a$b") {
		t.Fatal("legacy password format accepted")
	}
}
