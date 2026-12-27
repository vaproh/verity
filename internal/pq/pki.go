package pq

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// MLDSAParams returns the named FIPS 204 parameter set.
func MLDSAParams(name string) (mldsa.Parameters, error) {
	switch name {
	case "44", "ML-DSA-44", "mldsa44":
		return mldsa.MLDSA44(), nil
	case "65", "ML-DSA-65", "mldsa65", "":
		return mldsa.MLDSA65(), nil
	case "87", "ML-DSA-87", "mldsa87":
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("pq: unknown ML-DSA parameter set %q", name)
	}
}

// MLDSASign signs msg directly with the private key (no pre-hash).
func MLDSASign(priv *mldsa.PrivateKey, msg []byte) ([]byte, error) {
	return priv.Sign(rand.Reader, msg, nil)
}

// MLDSAVerify verifies a direct ML-DSA signature.
func MLDSAVerify(pub *mldsa.PublicKey, msg, sig []byte) error {
	return mldsa.Verify(pub, msg, sig, nil)
}

// PKIPaths are the files written by GenerateMLDSAFiles.
type PKIPaths struct {
	CAPath     string
	CAKeyPath  string
	CertPath   string
	KeyPath    string
	Hostnames  []string
	ValidUntil time.Time
}

// GenerateMLDSAFiles creates an ML-DSA-87 root CA and an ML-DSA-65 server
// leaf certificate for hostnames. Existing files are never overwritten.
func GenerateMLDSAFiles(dir string, hostnames []string, validDays int) (*PKIPaths, error) {
	if len(hostnames) == 0 {
		hostnames = []string{"localhost"}
	}
	if validDays <= 0 {
		validDays = 365
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	paths := &PKIPaths{
		CAPath:     filepath.Join(dir, "ca.crt"),
		CAKeyPath:  filepath.Join(dir, "ca.key"),
		CertPath:   filepath.Join(dir, "server.crt"),
		KeyPath:    filepath.Join(dir, "server.key"),
		Hostnames:  append([]string(nil), hostnames...),
		ValidUntil: time.Now().UTC().AddDate(0, 0, validDays),
	}
	for _, p := range []string{paths.CAPath, paths.CAKeyPath, paths.CertPath, paths.KeyPath} {
		if _, err := os.Stat(p); err == nil {
			return nil, fmt.Errorf("pq: refusing to overwrite existing %s", p)
		}
	}
	now := time.Now().UTC()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Verity Post-Quantum Root CA", Organization: []string{"Verity"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.PublicKey(), caKey)
	if err != nil {
		return nil, fmt.Errorf("pq: create ML-DSA CA: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	leafKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:   serial,
		Subject:        pkix.Name{CommonName: hostnames[0], Organization: []string{"Verity"}},
		NotBefore:      now.Add(-time.Hour),
		NotAfter:       paths.ValidUntil,
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:       hostnames,
		AuthorityKeyId: caCert.SubjectKeyId,
		SubjectKeyId:   leafKey.PublicKey().Bytes()[:20],
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.PublicKey(), caKey)
	if err != nil {
		return nil, fmt.Errorf("pq: create ML-DSA leaf: %w", err)
	}
	caKeyDER, err := x509.MarshalPKCS8PrivateKey(caKey)
	if err != nil {
		return nil, err
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return nil, err
	}
	write := func(path, typ string, der []byte, mode os.FileMode) error {
		return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
	}
	if err := write(paths.CAPath, "CERTIFICATE", caDER, 0o644); err != nil {
		return nil, err
	}
	if err := write(paths.CAKeyPath, "PRIVATE KEY", caKeyDER, 0o600); err != nil {
		return nil, err
	}
	if err := write(paths.CertPath, "CERTIFICATE", leafDER, 0o644); err != nil {
		return nil, err
	}
	if err := write(paths.KeyPath, "PRIVATE KEY", leafKeyDER, 0o600); err != nil {
		return nil, err
	}
	return paths, nil
}

// LoadMLDSAPrivateKeyPEM parses a PEM PKCS#8 ML-DSA private key.
func LoadMLDSAPrivateKeyPEM(data []byte) (*mldsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("pq: invalid ML-DSA private key PEM")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pq: parse ML-DSA private key: %w", err)
	}
	priv, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, errors.New("pq: not an ML-DSA private key")
	}
	return priv, nil
}

// LoadMLDSAPublicKeyPEM parses a PEM X.509 ML-DSA certificate and returns its key.
func LoadMLDSAPublicKeyPEM(data []byte) (*mldsa.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("pq: invalid ML-DSA certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("pq: parse ML-DSA certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok {
		return nil, errors.New("pq: certificate does not carry an ML-DSA public key")
	}
	return pub, nil
}

// EdgeSigner signs edge verification tokens with ML-DSA-65.
type EdgeSigner struct {
	priv *mldsa.PrivateKey
	pub  *mldsa.PublicKey
}

// NewEdgeSigner builds a signer from a base64url-encoded 32-byte seed.
func NewEdgeSigner(seedB64 string) (*EdgeSigner, error) {
	seed, err := base64.RawURLEncoding.DecodeString(seedB64)
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, errors.New("pq: edge signing seed must be 32 base64url bytes")
	}
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	return &EdgeSigner{priv: priv, pub: priv.PublicKey()}, nil
}

// NewRandomEdgeSigner creates a signer with a fresh seed.
func NewRandomEdgeSigner() (*EdgeSigner, string, error) {
	seed, err := RandomBytes(mldsa.PrivateKeySize)
	if err != nil {
		return nil, "", err
	}
	enc := base64.RawURLEncoding.EncodeToString(seed)
	s, err := NewEdgeSigner(enc)
	return s, enc, err
}

// PublicKey returns the base64url ML-DSA-65 public key.
func (s *EdgeSigner) PublicKey() string {
	return base64.RawURLEncoding.EncodeToString(s.pub.Bytes())
}

// Sign returns the base64url signature over msg.
func (s *EdgeSigner) Sign(msg []byte) (string, error) {
	sig, err := MLDSASign(s.priv, msg)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyEdgeSignature verifies a base64url ML-DSA-65 signature with a
// base64url public key.
func VerifyEdgeSignature(pubB64 string, msg []byte, sigB64 string) error {
	pubBytes, err := base64.RawURLEncoding.DecodeString(pubB64)
	if err != nil {
		return err
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubBytes)
	if err != nil {
		return err
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return err
	}
	return MLDSAVerify(pub, msg, sig)
}

// SignatureString encodes a detached ML-DSA signature as base64url text.
func SignatureString(sig []byte) string {
	return base64.RawURLEncoding.EncodeToString(sig)
}

// ParseSignatureString decodes a detached ML-DSA signature.
func ParseSignatureString(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("pq: empty signature")
	}
	return b, nil
}
