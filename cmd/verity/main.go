// Command verity is the single-binary Verity server: verification API, admin
// dashboard, embedded widget and asset storage.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/vaproh/verity/internal/api"
	"github.com/vaproh/verity/internal/assets"
	"github.com/vaproh/verity/internal/config"
	"github.com/vaproh/verity/internal/engine"
	"github.com/vaproh/verity/internal/observability"
	"github.com/vaproh/verity/internal/providers"
	"github.com/vaproh/verity/internal/providers/arithmetic"
	"github.com/vaproh/verity/internal/providers/audio"
	"github.com/vaproh/verity/internal/providers/cognitive"
	"github.com/vaproh/verity/internal/providers/image"
	"github.com/vaproh/verity/internal/providers/pow"
	"github.com/vaproh/verity/internal/providers/text"
	"github.com/vaproh/verity/internal/risk/collectors/network"
	"github.com/vaproh/verity/internal/storage/sqlite"
	"github.com/vaproh/verity/internal/token"
	"github.com/vaproh/verity/web"
)

// Version is set at build time via -ldflags "-X main.Version=v1.0.0".
var Version = "1.0.0"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "verity:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `Verity %s — self-hosted CAPTCHA platform

Usage:
  verity [serve] [--config path]   start the server (default command)
  verity backup --config path <destination>
  verity hash-password [--username admin]
                                   validate a password from stdin against the admin
                                   policy and print its Argon2id PHC hash
  verity config show [--config path]
                                   print the resolved config (secrets redacted)
  verity pki init --dir DIR [--host h1,h2] [--days 365]
                                   create an ML-DSA-87 CA and ML-DSA-65 TLS leaf
  verity pki sign --key FILE --in FILE --out FILE.sig
                                   ML-DSA detached signature for release artifacts
  verity pki verify --cert FILE --in FILE --sig FILE
                                   verify an ML-DSA detached signature
  verity version                   print the version

Configuration is read from --config (or $VERITY_CONFIG, default verity.yaml when
present) and overridden by VERITY_* environment variables.
`, Version)
}

func run(args []string) error {
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = args[0]
		args = args[1:]
	}
	switch cmd {
	case "version", "--version", "-version":
		fmt.Println(Version)
		return nil
	case "help", "--help", "-h":
		usage()
		return nil
	case "hash-password":
		return hashPasswordCmd(args)
	case "backup":
		return backupCmd(args)
	case "pki":
		return pkiCmd(args)
	case "config":
		if len(args) > 0 && args[0] == "show" {
			return configShowCmd(args[1:])
		}
		return fmt.Errorf("usage: verity config show [--config path]")
	case "serve":
		return serveCmd(args)
	default:
		usage()
		return fmt.Errorf("unknown command %q", cmd)
	}
}

// configPath resolves the config file from --config / VERITY_CONFIG. When the
// default file is missing we proceed with environment-only configuration; an
// explicitly requested file must exist.
func configPath(args []string) (path string, explicit bool, err error) {
	path = os.Getenv("VERITY_CONFIG")
	explicit = path != ""
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--config" || a == "-config":
			if i+1 >= len(args) {
				return "", true, errors.New("--config requires a path")
			}
			path = args[i+1]
			explicit = true
			i++
		case strings.HasPrefix(a, "--config="):
			path = strings.TrimPrefix(a, "--config=")
			explicit = true
		default:
			return "", false, fmt.Errorf("unknown argument %q", a)
		}
	}
	if path == "" {
		path = "verity.yaml"
	}
	if !explicit {
		if _, statErr := os.Stat(path); statErr != nil {
			return "", false, nil
		}
	}
	return path, explicit, nil
}

func loadConfig(args []string) (*config.Config, error) {
	path, _, err := configPath(args)
	if err != nil {
		return nil, err
	}
	return config.Load(path)
}

func hashPasswordCmd(args []string) error {
	username := "admin"
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--username" || args[i] == "-username":
			if i+1 >= len(args) {
				return errors.New("--username requires a value")
			}
			username = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--username="):
			username = strings.TrimPrefix(args[i], "--username=")
		default:
			return fmt.Errorf("unknown hash-password argument %q", args[i])
		}
	}
	reader := bufio.NewReader(io.LimitReader(os.Stdin, int64(token.MaxPasswordLength)*4+64))
	line, err := reader.ReadString('\n')
	if err != nil && line == "" {
		return errors.New("no password provided on stdin")
	}
	pw := strings.TrimRight(line, "\r\n")
	if err := token.ValidatePassword(pw, username); err != nil {
		return fmt.Errorf("invalid password: %w", err)
	}
	hash, err := token.HashPassword(pw)
	if err != nil {
		return err
	}
	fmt.Println(hash)
	return nil
}

func backupCmd(args []string) error {
	var dest string
	var rest []string
	// split positional args from flags
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" || a == "-config" {
			rest = append(rest, a)
			if i+1 < len(args) {
				rest = append(rest, args[i+1])
				i++
			}
			continue
		}
		if strings.HasPrefix(a, "--config=") || strings.HasPrefix(a, "-") {
			rest = append(rest, a)
			continue
		}
		if dest == "" {
			dest = a
		}
	}
	cfg, err := loadConfig(rest)
	if err != nil {
		return err
	}
	if dest == "" {
		return errors.New("usage: verity backup [--config path] <destination>")
	}
	// Never create (and then "back up") an empty database when the configured
	// path is mistyped or the data volume is not mounted.
	if st, serr := os.Stat(cfg.Database.Path); serr != nil {
		return fmt.Errorf("database %s is not accessible: %w", cfg.Database.Path, serr)
	} else if !st.Mode().IsRegular() {
		return fmt.Errorf("database path %s is not a regular file", cfg.Database.Path)
	}
	store, err := sqlite.Open(cfg.Database.Path, 1)
	if err != nil {
		return err
	}
	defer store.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := store.Backup(ctx, dest); err != nil {
		return err
	}
	fmt.Printf("database snapshot written to %s\ncopy the assets directory (%s) separately to complete the backup\n", dest, cfg.Assets.Dir)
	return nil
}

func serveCmd(args []string) error {
	cfg, err := loadConfig(args)
	if err != nil {
		return err
	}
	logger := observability.NewLogger(cfg.LogLevel, !cfg.IsProduction())
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := sqlite.Open(cfg.Database.Path, cfg.Database.MaxOpenConns)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer store.Close()

	registry := providers.NewRegistry()
	registry.MustRegister(pow.New(), arithmetic.New(), image.New(), text.New(), audio.New(), cognitive.New())

	var netSet *network.Set
	if len(cfg.Risk.Network.Feeds) > 0 {
		feeds := make([]network.Feed, 0, len(cfg.Risk.Network.Feeds))
		for _, f := range cfg.Risk.Network.Feeds {
			feeds = append(feeds, network.Feed{Name: f.Name, Path: f.Path, Kind: f.Kind})
		}
		netSet, err = network.Load(feeds)
		if err != nil {
			return fmt.Errorf("load network feeds: %w", err)
		}
	}

	assetSvc, err := assets.New(cfg.Assets, store, web.PacksFS(), logger)
	if err != nil {
		return err
	}
	if seeded, serr := assetSvc.SeedBuiltins(ctx); serr != nil {
		return fmt.Errorf("seed built-in assets: %w", serr)
	} else if seeded > 0 {
		logger.Info("built-in asset packs seeded", "assets_added", seeded)
	}
	if reconciled, rerr := assetSvc.ReconcileDigests(ctx); rerr != nil {
		return fmt.Errorf("reconcile uploaded asset digests: %w", rerr)
	} else if reconciled > 0 {
		logger.Info("uploaded asset digests reconciled", "assets_updated", reconciled)
	}

	eng, err := engine.New(ctx, cfg, store, registry, netSet, logger)
	if err != nil {
		return err
	}
	defer eng.Close() // flushes queued audit entries before the store closes
	srv, err := api.New(ctx, api.Options{
		Cfg: cfg, Store: store, Engine: eng, Assets: assetSvc, Logger: logger, Version: Version,
	})
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: time.Duration(cfg.Limits.ReadHeaderTimeoutSeconds) * time.Second,
		ReadTimeout:       time.Duration(cfg.Limits.ReadTimeoutSeconds) * time.Second,
		WriteTimeout:      time.Duration(cfg.Limits.WriteTimeoutSeconds) * time.Second,
		IdleTimeout:       time.Duration(cfg.Limits.IdleTimeoutSeconds) * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelError),
	}

	// Background maintenance: cleanup job runs immediately and then periodically.
	// Its lifetime is tracked so shutdown can stop it before closing the store.
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	cleanupDone := make(chan struct{})
	go func() {
		defer close(cleanupDone)
		cleanup := func() {
			cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := store.Cleanup(cctx, time.Now(), cfg.Retention.AuditDays); err != nil {
				logger.Warn("cleanup failed", "error", err)
			}
		}
		cleanup()
		interval := time.Duration(cfg.Retention.CleanupIntervalMins) * time.Minute
		if interval < time.Minute {
			interval = time.Minute
		}
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-bgCtx.Done():
				return
			case <-t.C:
				cleanup()
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("verity listening",
			"version", Version, "env", cfg.Env, "listen", cfg.Listen, "base_url", cfg.BaseURL,
			"tls_mode", cfg.TLS.Mode, "database", cfg.Database.Path, "assets", cfg.Assets.Dir)
		if cfg.Env == "development" {
			logger.Warn("development mode: plain HTTP and relaxed checks are allowed; do not expose this instance to the internet")
		}
		var serveErr error
		if cfg.TLS.Mode == "direct" {
			tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
			if cfg.TLS.Profile == "pq-strict" {
				// shortcut: Go's TLS 1.3 stack negotiates the cipher from the
				// client's preference list, so only an external terminator such
				// as deployments/pq-tls can enforce AES-256-GCM-only. The direct
				// server still pins ML-KEM-1024 and ML-DSA certificates.
				tlsCfg.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
			}
			httpSrv.TLSConfig = tlsCfg
			serveErr = httpSrv.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	stopBackground := func() {
		bgCancel()
		<-cleanupDone
	}

	select {
	case <-ctx.Done():
		logger.Info("shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			_ = httpSrv.Close()
		}
		// Stop background work before deferred eng.Close() and store.Close().
		stopBackground()
		return nil
	case err := <-errCh:
		stopBackground()
		if err != nil {
			return fmt.Errorf("http server: %w", err)
		}
		return nil
	}
}
