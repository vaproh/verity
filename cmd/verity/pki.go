package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/vaproh/verity/internal/pq"
)

func pkiCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: verity pki init|sign|verify ...")
	}
	sub := args[0]
	fs := flag.NewFlagSet("pki "+sub, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	switch sub {
	case "init":
		dir := fs.String("dir", "pki", "output directory")
		hosts := fs.String("host", "localhost", "comma-separated DNS names/IPs")
		days := fs.Int("days", 365, "leaf validity in days")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		var list []string
		for _, h := range strings.Split(*hosts, ",") {
			if h = strings.TrimSpace(h); h != "" {
				list = append(list, h)
			}
		}
		paths, err := pq.GenerateMLDSAFiles(*dir, list, *days)
		if err != nil {
			return err
		}
		fmt.Printf("ca:     %s\nca key: %s\ncert:   %s\nkey:    %s\n", paths.CAPath, paths.CAKeyPath, paths.CertPath, paths.KeyPath)
		fmt.Println("Strict terminator: use deployments/pq-tls/nginx.conf (ML-KEM-1024 + ML-DSA + TLS_AES_256_GCM_SHA384 only).")
		return nil
	case "sign":
		key := fs.String("key", "", "ML-DSA private key PEM")
		in := fs.String("in", "", "file to sign")
		out := fs.String("out", "", "signature output file")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *key == "" || *in == "" || *out == "" {
			return errors.New("pki sign requires --key, --in and --out")
		}
		keyPEM, err := os.ReadFile(*key)
		if err != nil {
			return err
		}
		priv, err := pq.LoadMLDSAPrivateKeyPEM(keyPEM)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		sig, err := pq.MLDSASign(priv, data)
		if err != nil {
			return err
		}
		return os.WriteFile(*out, []byte(pq.SignatureString(sig)), 0o644)
	case "verify":
		cert := fs.String("cert", "", "ML-DSA certificate PEM")
		in := fs.String("in", "", "signed file")
		sig := fs.String("sig", "", "detached signature")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *cert == "" || *in == "" || *sig == "" {
			return errors.New("pki verify requires --cert, --in and --sig")
		}
		certPEM, err := os.ReadFile(*cert)
		if err != nil {
			return err
		}
		pub, err := pq.LoadMLDSAPublicKeyPEM(certPEM)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(*in)
		if err != nil {
			return err
		}
		sigBytes, err := os.ReadFile(*sig)
		if err != nil {
			return err
		}
		signature, err := pq.ParseSignatureString(string(sigBytes))
		if err != nil {
			return err
		}
		if err := pq.MLDSAVerify(pub, data, signature); err != nil {
			return fmt.Errorf("signature verification failed: %w", err)
		}
		fmt.Println("signature valid")
		return nil
	default:
		return fmt.Errorf("unknown pki command %q", sub)
	}
}
