package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func prodEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"VERITY_ENV", "VERITY_LISTEN", "VERITY_BASE_URL", "VERITY_DATA_DIR", "VERITY_LOG_LEVEL",
		"VERITY_ADMIN_USERNAME", "VERITY_ADMIN_HOST", "VERITY_ADMIN_PASSWORD", "VERITY_ADMIN_PASSWORD_HASH", "VERITY_TLS_MODE",
		"VERITY_TLS_CERT_FILE", "VERITY_TLS_KEY_FILE", "VERITY_DATABASE_PATH", "VERITY_ASSETS_DIR",
		"VERITY_TRUSTED_PROXIES", "VERITY_TOKEN_TTL", "VERITY_SESSION_TTL", "VERITY_DB_MAX_CONNS",
		"VERITY_MAX_BODY_BYTES", "VERITY_CONFIG"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
}

func TestLoadRejectsUnsafeProductionDefaults(t *testing.T) {
	prodEnv(t)
	// No admin password at all.
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("expected admin password error, got %v", err)
	}
	t.Setenv("VERITY_ADMIN_PASSWORD", "Tq9vK2mX8pLr4Zc7")
	// Missing base_url.
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "base_url") {
		t.Fatalf("expected base_url error, got %v", err)
	}
	t.Setenv("VERITY_BASE_URL", "http://captcha.example.com")
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https error, got %v", err)
	}
	t.Setenv("VERITY_BASE_URL", "https://captcha.example.com/")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("valid production config rejected: %v", err)
	}
	if cfg.BaseURL != "https://captcha.example.com" {
		t.Fatalf("base URL should be trimmed: %q", cfg.BaseURL)
	}
	if !cfg.IsProduction() || !cfg.IsHTTPS() {
		t.Fatal("expected production/https")
	}
}

func TestProductionRejectsWeakAndPlaceholderPasswords(t *testing.T) {
	prodEnv(t)
	t.Setenv("VERITY_BASE_URL", "https://captcha.example.com")
	for _, pw := range []string{
		"short", "CHANGE_THIS", "changeme", "password", "admin", "verity", "secret",
		"CHANGE_THIS_TO_A_LONG_RANDOM_PASSWORD", "change-me-to-a-long-random-password",
		"use-a-long-random-password", "replace-with-your-own-32-char-secret",
		"YourPassword123!", "my-placeholder-password",
	} {
		t.Setenv("VERITY_ADMIN_PASSWORD", pw)
		if _, err := Load(""); err == nil {
			t.Fatalf("password %q should be rejected in production", pw)
		}
	}
	// A pre-computed hash is accepted (strength is baked into it).
	t.Setenv("VERITY_ADMIN_PASSWORD", "")
	t.Setenv("VERITY_ADMIN_PASSWORD_HASH", "$argon2id$v=19$m=4096,t=1,p=1$Jauy/xTnlFZFtsssLXKmDA$CeWheeOHFSXeD3XyIonxz+A6IKvS03loYLF70Q9WmWc")
	if _, err := Load(""); err != nil {
		t.Fatalf("password hash should be accepted: %v", err)
	}
	// Setting both is ambiguous.
	t.Setenv("VERITY_ADMIN_PASSWORD", "long-enough-password")
	if _, err := Load(""); err == nil {
		t.Fatal("setting both password and password_hash must fail")
	}
}

func TestDevelopmentAllowsHTTP(t *testing.T) {
	prodEnv(t)
	t.Setenv("VERITY_ENV", "development")
	t.Setenv("VERITY_ADMIN_PASSWORD", "dev")
	t.Setenv("VERITY_LISTEN", ":9090")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("development config rejected: %v", err)
	}
	if cfg.BaseURL != "http://localhost:9090" {
		t.Fatalf("unexpected dev base url %q", cfg.BaseURL)
	}
	if cfg.Database.Path != filepath.Join("/data", "verity.db") {
		t.Fatalf("default db path should derive from data dir, got %q", cfg.Database.Path)
	}
}

func TestYAMLAndEnvPrecedence(t *testing.T) {
	prodEnv(t)
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "verity.yaml")
	yaml := `
env: production
listen: ":8443"
base_url: https://captcha.example.com
data_dir: ` + dir + `
admin:
  username: root
  password: "a-long-yaml-password"
trusted_proxies:
  - 127.0.0.1/32
  - 10.0.0.0/8
tokens:
  expiration_seconds: 90
risk:
  network:
    feeds:
      - name: test-blocklist
        path: /tmp/nonexistent-feed.txt
        kind: blocklist
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("yaml config rejected: %v", err)
	}
	if cfg.Listen != ":8443" || cfg.Admin.Username != "root" || cfg.Tokens.ExpirationSeconds != 90 {
		t.Fatalf("yaml values not applied: %+v", cfg)
	}
	if cfg.Database.Path != filepath.Join(dir, "verity.db") {
		t.Fatalf("db path not derived from data_dir: %q", cfg.Database.Path)
	}
	if cfg.Assets.Dir != filepath.Join(dir, "assets") {
		t.Fatalf("assets dir not derived: %q", cfg.Assets.Dir)
	}
	if got := cfg.Prefixes(); len(got) != 2 {
		t.Fatalf("expected 2 trusted prefixes, got %d", len(got))
	}
	// Environment overrides YAML.
	t.Setenv("VERITY_LISTEN", ":9443")
	t.Setenv("VERITY_TOKEN_TTL", "150")
	t.Setenv("VERITY_TRUSTED_PROXIES", "192.168.0.0/16, 10.1.2.3")
	cfg, err = Load(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":9443" || cfg.Tokens.ExpirationSeconds != 150 {
		t.Fatalf("env override failed: %+v", cfg)
	}
	if len(cfg.TrustedProxies) != 2 || len(cfg.Prefixes()) != 2 {
		t.Fatalf("trusted proxies override failed: %v", cfg.TrustedProxies)
	}
}

func TestYAMLRejectsUnknownFields(t *testing.T) {
	prodEnv(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(p, []byte("env: development\nbogus_key: 1\nadmin:\n  password: dev\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Fatal("unknown YAML fields must be rejected")
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Fatal("missing explicit config file must fail")
	}
}

func TestValidationErrors(t *testing.T) {
	prodEnv(t)
	t.Setenv("VERITY_ENV", "development")
	t.Setenv("VERITY_ADMIN_PASSWORD", "dev")
	cases := []struct {
		key, val string
		want     string
	}{
		{"VERITY_ENV", "staging", "env must be"},
		{"VERITY_LOG_LEVEL", "trace", "log_level"},
		{"VERITY_TOKEN_TTL", "5", "expiration_seconds"},
		{"VERITY_SESSION_TTL", "10", "expiration_seconds"},
		{"VERITY_DB_MAX_CONNS", "0", "max_open_conns"},
		{"VERITY_TLS_MODE", "direct", "cert_file"},
		{"VERITY_TRUSTED_PROXIES", "not-an-ip", "trusted_proxies"},
		{"VERITY_TRUSTED_PROXIES", "10.0.0.0/99", "trusted_proxies"},
		{"VERITY_TOKEN_TTL", "abc", "must be an integer"},
	}
	for _, tc := range cases {
		prodEnv(t)
		t.Setenv("VERITY_ENV", "development")
		t.Setenv("VERITY_ADMIN_PASSWORD", "dev")
		t.Setenv(tc.key, tc.val)
		_, err := Load("")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s=%q: expected error containing %q, got %v", tc.key, tc.val, tc.want, err)
		}
	}
}

func TestPlaceholderDevPasswordStillRejectedInProductionEnvOnly(t *testing.T) {
	prodEnv(t)
	t.Setenv("VERITY_ENV", "development")
	t.Setenv("VERITY_ADMIN_PASSWORD", "admin")
	if _, err := Load(""); err != nil {
		t.Fatalf("dev mode should accept a short password: %v", err)
	}
}

func TestValidateRejectsOutOfRangeLimitsAndZipCaps(t *testing.T) {
	base := Default()
	base.Admin.Password = "Tq9vK2mX8pLr4Zc7"
	base.BaseURL = "https://captcha.example.com"
	if err := base.Validate(); err != nil {
		t.Fatalf("default config should validate: %v", err)
	}
	cases := []struct {
		name string
		when func(c *Config)
	}{
		{"zip bytes", func(c *Config) { c.Assets.MaxZipBytes = 0 }},
		{"zip entries", func(c *Config) { c.Assets.MaxZipEntries = -1 }},
		{"zip decompressed below zip", func(c *Config) { c.Assets.MaxZipDecompressedBytes = 1 << 20 }},
		{"zip smaller than upload cap", func(c *Config) { c.Assets.MaxUploadBytes = 30 << 20 }},
		{"challenge limit zero", func(c *Config) { c.Limits.ChallengePerMinuteIP = 0 }},
		{"verify limit negative", func(c *Config) { c.Limits.VerifyPerMinuteIP = -5 }},
		{"login limit zero", func(c *Config) { c.Limits.AdminLoginPerMinute = 0 }},
		{"read timeout zero", func(c *Config) { c.Limits.ReadTimeoutSeconds = 0 }},
		{"write timeout huge", func(c *Config) { c.Limits.WriteTimeoutSeconds = 100000 }},
		{"cleanup interval", func(c *Config) { c.Retention.CleanupIntervalMins = 0 }},
		{"base url credentials", func(c *Config) { c.BaseURL = "https://user:pass@captcha.example.com" }},
	}
	for _, tc := range cases {
		c := base
		tc.when(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: expected validation error", tc.name)
		}
	}
}

func TestProductionEnforcesSharedPasswordPolicy(t *testing.T) {
	prodEnv(t)
	t.Setenv("VERITY_BASE_URL", "https://captcha.example.com")
	cases := []struct {
		pw   string
		want string
	}{
		{"aaaaaaaaaaaaaaaa", "two of"},
		{"my-admin-long-pass-1", "username"},
		{"password1234", "too common"},
		{strings.Repeat("a1", 101), "12–200"},
	}
	for _, tc := range cases {
		t.Setenv("VERITY_ADMIN_PASSWORD", tc.pw)
		_, err := Load("")
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("password %q: expected error containing %q, got %v", tc.pw, tc.want, err)
		}
	}
	// A 200-rune password with two classes is accepted; 201 is rejected.
	t.Setenv("VERITY_ADMIN_PASSWORD", strings.Repeat("a1", 100))
	if _, err := Load(""); err != nil {
		t.Fatalf("200-rune password should be accepted: %v", err)
	}
	// Development stays relaxed.
	t.Setenv("VERITY_ENV", "development")
	t.Setenv("VERITY_ADMIN_PASSWORD", "admin")
	if _, err := Load(""); err != nil {
		t.Fatalf("development short password should be accepted: %v", err)
	}
}

func TestAdminHostValidation(t *testing.T) {
	prodEnv(t)
	t.Setenv("VERITY_ADMIN_PASSWORD", "Tq9vK2mX8pLr4Zc7")
	t.Setenv("VERITY_BASE_URL", "https://captcha.example.com")
	t.Setenv("VERITY_ADMIN_HOST", "https://captcha.example.com/admin")
	if _, err := Load(""); err == nil || !strings.Contains(err.Error(), "admin.host") {
		t.Fatalf("expected admin.host validation error, got %v", err)
	}
	t.Setenv("VERITY_ADMIN_HOST", "captcha.example.com")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("valid admin.host rejected: %v", err)
	}
	if cfg.Admin.Host != "captcha.example.com" {
		t.Fatalf("admin.host = %q", cfg.Admin.Host)
	}
}
