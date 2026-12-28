// Package config loads Verity's YAML configuration and applies environment
// variable overrides. It performs the production safety checks that prevent
// the server from starting with unsafe defaults.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/vaproh/verity/internal/pq"
	"github.com/vaproh/verity/internal/token"
)

type Config struct {
	Env            string           `yaml:"env"`
	Listen         string           `yaml:"listen"`
	BaseURL        string           `yaml:"base_url"`
	DataDir        string           `yaml:"data_dir"`
	LogLevel       string           `yaml:"log_level"`
	Admin          AdminConfig      `yaml:"admin"`
	TLS            TLSConfig        `yaml:"tls"`
	TrustedProxies []string         `yaml:"trusted_proxies"`
	Database       DatabaseConfig   `yaml:"database"`
	Assets         AssetsConfig     `yaml:"assets"`
	Limits         LimitsConfig     `yaml:"limits"`
	Tokens         TokensConfig     `yaml:"tokens"`
	Sessions       SessionsConfig   `yaml:"sessions"`
	Risk           RiskServerConfig `yaml:"risk"`
	Retention      RetentionConfig  `yaml:"retention"`
	Gate           GateConfig       `yaml:"gate"`
}

type AdminConfig struct {
	Username     string `yaml:"username"`
	Host         string `yaml:"host"`          // optional canonical hostname for /admin and /api/v1/admin
	Password     string `yaml:"password"`      // plaintext; hashed in memory at startup, never written to disk
	PasswordHash string `yaml:"password_hash"` // PHC Argon2id string ($argon2id$v=19$m=...,t=...,p=...$salt$hash)
}

type TLSConfig struct {
	Mode     string `yaml:"mode"`    // off | behind_proxy | direct
	Profile  string `yaml:"profile"` // pq-strict (default) | compat
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

type DatabaseConfig struct {
	Path         string `yaml:"path"`
	MaxOpenConns int    `yaml:"max_open_conns"`
}

type AssetsConfig struct {
	Dir                     string `yaml:"dir"`
	MaxUploadBytes          int64  `yaml:"max_upload_bytes"`
	MaxImageDimension       int    `yaml:"max_image_dimension"`
	MaxZipBytes             int64  `yaml:"max_zip_bytes"`
	MaxZipEntries           int    `yaml:"max_zip_entries"`
	MaxZipDecompressedBytes int64  `yaml:"max_zip_decompressed_bytes"`
	PerSiteQuota            int    `yaml:"per_site_quota"`
}

type LimitsConfig struct {
	MaxBodyBytes              int64 `yaml:"max_body_bytes"`
	AdminLoginPerMinute       int   `yaml:"admin_login_per_minute"`
	AdminRequestsPerMinute    int   `yaml:"admin_requests_per_minute"`
	ChallengePerMinuteIP      int   `yaml:"challenge_per_minute_ip"`
	ChallengePerMinuteSession int   `yaml:"challenge_per_minute_session"`
	VerifyPerMinuteSession    int   `yaml:"verify_per_minute_session"`
	VerifyPerMinuteIP         int   `yaml:"verify_per_minute_ip"`
	SiteVerifyPerMinute       int   `yaml:"siteverify_per_minute"`
	ReadHeaderTimeoutSeconds  int   `yaml:"read_header_timeout_seconds"`
	ReadTimeoutSeconds        int   `yaml:"read_timeout_seconds"`
	WriteTimeoutSeconds       int   `yaml:"write_timeout_seconds"`
	IdleTimeoutSeconds        int   `yaml:"idle_timeout_seconds"`
}

type TokensConfig struct {
	ExpirationSeconds int `yaml:"expiration_seconds"`
}

type SessionsConfig struct {
	ExpirationSeconds int `yaml:"expiration_seconds"`
}

type RiskServerConfig struct {
	Network NetworkConfig `yaml:"network"`
}

type NetworkConfig struct {
	Feeds     []NetworkFeed `yaml:"feeds"`
	GeoIPFile string        `yaml:"geoip_file"` // optional offline CSV cidr,country,asn
}

type NetworkFeed struct {
	Name string `yaml:"name"`
	Path string `yaml:"path"`
	Kind string `yaml:"kind"` // blocklist | hosting | vpn | proxy
}

type GateConfig struct {
	DeviceSecret string `yaml:"device_secret"` // shared HMAC-SHA3-512 secret for signed device passports (verity-gate)
}

type RetentionConfig struct {
	AuditDays           int `yaml:"audit_days"`
	CleanupIntervalMins int `yaml:"cleanup_interval_minutes"`
}

// Default returns the built-in defaults. Env defaults to production so that an
// unconfigured deployment fails closed instead of running insecurely.
func Default() Config {
	return Config{
		Env:      "production",
		Listen:   ":8080",
		BaseURL:  "",
		DataDir:  "/data",
		LogLevel: "info",
		Admin: AdminConfig{
			Username: "admin",
		},
		TLS:            TLSConfig{Mode: "off", Profile: "pq-strict"},
		TrustedProxies: []string{},
		Database: DatabaseConfig{
			Path:         "",
			MaxOpenConns: 8,
		},
		Assets: AssetsConfig{
			Dir:                     "",
			MaxUploadBytes:          5 << 20,
			MaxImageDimension:       4096,
			MaxZipBytes:             20 << 20,
			MaxZipEntries:           200,
			MaxZipDecompressedBytes: 60 << 20,
			PerSiteQuota:            500,
		},
		Limits: LimitsConfig{
			MaxBodyBytes:              1 << 20,
			AdminLoginPerMinute:       10,
			AdminRequestsPerMinute:    600,
			ChallengePerMinuteIP:      30,
			ChallengePerMinuteSession: 12,
			VerifyPerMinuteSession:    30,
			VerifyPerMinuteIP:         60,
			SiteVerifyPerMinute:       600,
			ReadHeaderTimeoutSeconds:  5,
			ReadTimeoutSeconds:        60,
			WriteTimeoutSeconds:       60,
			IdleTimeoutSeconds:        60,
		},
		Tokens:    TokensConfig{ExpirationSeconds: 120},
		Sessions:  SessionsConfig{ExpirationSeconds: 86400},
		Risk:      RiskServerConfig{Network: NetworkConfig{Feeds: []NetworkFeed{}}},
		Retention: RetentionConfig{AuditDays: 30, CleanupIntervalMins: 30},
	}
}

// Load reads the YAML file at path (if non-empty), applies environment
// overrides, fills derived paths and validates the result.
func Load(path string) (*Config, error) {
	cfg := Default()
	if path != "" {
		data, err := loadConfigData(path)
		if err != nil {
			return nil, err
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	if err := applyEnv(&cfg); err != nil {
		return nil, err
	}
	if cfg.BaseURL == "" && cfg.Env == "development" {
		// Bind addresses like ":8080", "0.0.0.0:8080" and "[::]:8080" are not
		// dialable hosts; point the default URL at localhost instead.
		hostPort := cfg.Listen
		if strings.HasPrefix(hostPort, ":") {
			hostPort = "localhost" + hostPort
		} else if strings.HasPrefix(hostPort, "0.0.0.0:") {
			hostPort = "localhost:" + strings.TrimPrefix(hostPort, "0.0.0.0:")
		} else if strings.HasPrefix(hostPort, "[::]:") {
			hostPort = "localhost:" + strings.TrimPrefix(hostPort, "[::]:")
		}
		cfg.BaseURL = "http://" + hostPort
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.Database.Path == "" {
		cfg.Database.Path = filepath.Join(cfg.DataDir, "verity.db")
	}
	if cfg.Assets.Dir == "" {
		cfg.Assets.Dir = filepath.Join(cfg.DataDir, "assets")
	}
	cfg.Env = strings.ToLower(strings.TrimSpace(cfg.Env))
	cfg.LogLevel = strings.ToLower(strings.TrimSpace(cfg.LogLevel))
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func applyEnv(c *Config) error {
	set := func(key string, dst *string) {
		if v, ok := os.LookupEnv(key); ok {
			*dst = v
		}
	}
	set("VERITY_ENV", &c.Env)
	set("VERITY_LISTEN", &c.Listen)
	set("VERITY_BASE_URL", &c.BaseURL)
	set("VERITY_DATA_DIR", &c.DataDir)
	set("VERITY_LOG_LEVEL", &c.LogLevel)
	set("VERITY_ADMIN_USERNAME", &c.Admin.Username)
	set("VERITY_ADMIN_HOST", &c.Admin.Host)
	set("VERITY_ADMIN_PASSWORD", &c.Admin.Password)
	set("VERITY_ADMIN_PASSWORD_HASH", &c.Admin.PasswordHash)
	set("VERITY_TLS_MODE", &c.TLS.Mode)
	set("VERITY_TLS_PROFILE", &c.TLS.Profile)
	set("VERITY_TLS_CERT_FILE", &c.TLS.CertFile)
	set("VERITY_TLS_KEY_FILE", &c.TLS.KeyFile)
	set("VERITY_DATABASE_PATH", &c.Database.Path)
	set("VERITY_ASSETS_DIR", &c.Assets.Dir)
	set("VERITY_GEOIP_FILE", &c.Risk.Network.GeoIPFile)
	set("VERITY_GATE_DEVICE_SECRET", &c.Gate.DeviceSecret)

	if v, ok := os.LookupEnv("VERITY_TRUSTED_PROXIES"); ok {
		c.TrustedProxies = splitList(v)
	}
	intSet := func(key string, dst *int) error {
		v, ok := os.LookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			return nil
		}
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("%s must be an integer", key)
		}
		*dst = n
		return nil
	}
	int64Set := func(key string, dst *int64) error {
		v, ok := os.LookupEnv(key)
		if !ok || strings.TrimSpace(v) == "" {
			return nil
		}
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return fmt.Errorf("%s must be an integer", key)
		}
		*dst = n
		return nil
	}
	for _, err := range []error{
		intSet("VERITY_TOKEN_TTL", &c.Tokens.ExpirationSeconds),
		intSet("VERITY_SESSION_TTL", &c.Sessions.ExpirationSeconds),
		intSet("VERITY_DB_MAX_CONNS", &c.Database.MaxOpenConns),
		int64Set("VERITY_MAX_BODY_BYTES", &c.Limits.MaxBodyBytes),
		intSet("VERITY_CHALLENGE_PER_MINUTE_IP", &c.Limits.ChallengePerMinuteIP),
		intSet("VERITY_CHALLENGE_PER_MINUTE_SESSION", &c.Limits.ChallengePerMinuteSession),
		intSet("VERITY_VERIFY_PER_MINUTE_IP", &c.Limits.VerifyPerMinuteIP),
		intSet("VERITY_VERIFY_PER_MINUTE_SESSION", &c.Limits.VerifyPerMinuteSession),
		intSet("VERITY_SITEVERIFY_PER_MINUTE", &c.Limits.SiteVerifyPerMinute),
		intSet("VERITY_ADMIN_LOGIN_PER_MINUTE", &c.Limits.AdminLoginPerMinute),
	} {
		if err != nil {
			return err
		}
	}
	return nil
}

// validHostname reports whether s is a simple DNS hostname (letters, digits,
// hyphens and dots; no wildcard, scheme, port or path).
func validHostname(s string) bool {
	if s == "" || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func splitList(v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	if strings.HasPrefix(v, "[") {
		v = strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
	}
	parts := strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.Trim(strings.TrimSpace(p), `"'`)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// Validate checks configuration values and enforces production safety.
func (c *Config) Validate() error {
	if c.Env != "production" && c.Env != "development" {
		return fmt.Errorf("env must be production or development, got %q", c.Env)
	}
	if c.Listen == "" {
		return errors.New("listen must not be empty")
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log_level must be debug, info, warn or error, got %q", c.LogLevel)
	}
	if c.Admin.Username == "" {
		return errors.New("admin.username must not be empty")
	}
	if host := strings.TrimSpace(c.Admin.Host); host != "" {
		if len(host) > 253 || !validHostname(host) {
			return errors.New("admin.host must be a hostname like captcha.example.com (no scheme, port or path)")
		}
		c.Admin.Host = host
	}
	if c.Admin.Password != "" && c.Admin.PasswordHash != "" {
		return errors.New("set either admin.password or admin.password_hash, not both")
	}
	if c.Admin.Password == "" && c.Admin.PasswordHash == "" {
		return errors.New("admin password is required: set VERITY_ADMIN_PASSWORD or admin.password_hash")
	}
	if c.Admin.PasswordHash != "" && !pq.ValidPasswordHash(c.Admin.PasswordHash) {
		return errors.New("admin.password_hash must be an Argon2id PHC hash ($argon2id$v=19$...)")
	}
	if secret := c.Gate.DeviceSecret; secret != "" {
		if len(secret) < 32 || len(secret) > 512 {
			return errors.New("gate.device_secret must be between 32 and 512 characters")
		}
		if strings.ContainsAny(secret, " \t\r\n") {
			return errors.New("gate.device_secret must not contain whitespace")
		}
		lower := strings.ToLower(secret)
		if strings.HasPrefix(lower, "change") || strings.HasPrefix(lower, "use-a-long-random") || strings.HasPrefix(lower, "changeme") {
			return errors.New("gate.device_secret must not be a placeholder value")
		}
	}
	if c.Tokens.ExpirationSeconds < 30 || c.Tokens.ExpirationSeconds > 900 {
		return errors.New("tokens.expiration_seconds must be between 30 and 900")
	}
	if c.Sessions.ExpirationSeconds < 300 || c.Sessions.ExpirationSeconds > 30*86400 {
		return errors.New("sessions.expiration_seconds must be between 300 and 2592000")
	}
	if c.Database.MaxOpenConns < 1 || c.Database.MaxOpenConns > 64 {
		return errors.New("database.max_open_conns must be between 1 and 64")
	}
	if c.Assets.MaxUploadBytes < 1024 || c.Assets.MaxUploadBytes > 50<<20 {
		return errors.New("assets.max_upload_bytes must be between 1 KiB and 50 MiB")
	}
	if c.Assets.MaxImageDimension < 64 || c.Assets.MaxImageDimension > 16384 {
		return errors.New("assets.max_image_dimension must be between 64 and 16384")
	}
	if c.Assets.PerSiteQuota < 1 || c.Assets.PerSiteQuota > 100000 {
		return errors.New("assets.per_site_quota must be between 1 and 100000")
	}
	if c.Assets.MaxZipBytes < 1<<20 || c.Assets.MaxZipBytes > 200<<20 {
		return errors.New("assets.max_zip_bytes must be between 1 MiB and 200 MiB")
	}
	if c.Assets.MaxZipEntries < 1 || c.Assets.MaxZipEntries > 5000 {
		return errors.New("assets.max_zip_entries must be between 1 and 5000")
	}
	if c.Assets.MaxZipDecompressedBytes < c.Assets.MaxZipBytes || c.Assets.MaxZipDecompressedBytes > 1<<30 {
		return errors.New("assets.max_zip_decompressed_bytes must be at least max_zip_bytes and at most 1 GiB")
	}
	if c.Assets.MaxZipBytes < c.Assets.MaxUploadBytes {
		return errors.New("assets.max_zip_bytes must be at least assets.max_upload_bytes")
	}
	if c.Limits.MaxBodyBytes < 1024 || c.Limits.MaxBodyBytes > 100<<20 {
		return errors.New("limits.max_body_bytes must be between 1 KiB and 100 MiB")
	}
	for _, l := range []struct {
		name  string
		value int
		upTo  int
	}{
		{"limits.admin_login_per_minute", c.Limits.AdminLoginPerMinute, 10000},
		{"limits.admin_requests_per_minute", c.Limits.AdminRequestsPerMinute, 1000000},
		{"limits.challenge_per_minute_ip", c.Limits.ChallengePerMinuteIP, 1000000},
		{"limits.challenge_per_minute_session", c.Limits.ChallengePerMinuteSession, 1000000},
		{"limits.verify_per_minute_ip", c.Limits.VerifyPerMinuteIP, 1000000},
		{"limits.verify_per_minute_session", c.Limits.VerifyPerMinuteSession, 1000000},
		{"limits.siteverify_per_minute", c.Limits.SiteVerifyPerMinute, 10000000},
		{"limits.read_header_timeout_seconds", c.Limits.ReadHeaderTimeoutSeconds, 600},
		{"limits.read_timeout_seconds", c.Limits.ReadTimeoutSeconds, 3600},
		{"limits.write_timeout_seconds", c.Limits.WriteTimeoutSeconds, 3600},
		{"limits.idle_timeout_seconds", c.Limits.IdleTimeoutSeconds, 3600},
		{"retention.cleanup_interval_minutes", c.Retention.CleanupIntervalMins, 7 * 24 * 60},
	} {
		if l.value < 1 || l.value > l.upTo {
			return fmt.Errorf("%s must be between 1 and %d", l.name, l.upTo)
		}
	}
	if c.Retention.AuditDays < 1 || c.Retention.AuditDays > 3650 {
		return errors.New("retention.audit_days must be between 1 and 3650")
	}
	for _, p := range c.TrustedProxies {
		if _, err := parsePrefix(p); err != nil {
			return fmt.Errorf("trusted_proxies: %w", err)
		}
	}
	switch c.TLS.Profile {
	case "pq-strict", "compat":
	default:
		return fmt.Errorf("tls.profile must be pq-strict or compat, got %q", c.TLS.Profile)
	}
	switch c.TLS.Mode {
	case "off", "behind_proxy", "direct":
	default:
		return fmt.Errorf("tls.mode must be off, behind_proxy or direct, got %q", c.TLS.Mode)
	}
	if c.TLS.Mode == "direct" && (c.TLS.CertFile == "" || c.TLS.KeyFile == "") {
		return errors.New("tls.mode direct requires tls.cert_file and tls.key_file")
	}
	for i, f := range c.Risk.Network.Feeds {
		if f.Name == "" || f.Path == "" {
			return fmt.Errorf("risk.network.feeds[%d] requires name and path", i)
		}
		switch f.Kind {
		case "blocklist", "hosting", "vpn", "proxy":
		default:
			return fmt.Errorf("risk.network.feeds[%d].kind must be blocklist, hosting, vpn or proxy", i)
		}
	}

	if c.Env == "production" {
		if c.Admin.Password != "" {
			if err := token.ValidatePassword(c.Admin.Password, c.Admin.Username); err != nil {
				return fmt.Errorf("refusing production start: admin %w (generate one with: openssl rand -base64 24)", err)
			}
		}
		if c.BaseURL == "" {
			return errors.New("refusing production start: base_url is required (must be https://...)")
		}
		u, err := url.Parse(c.BaseURL)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("refusing production start: base_url must be an https:// URL")
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return errors.New("base_url must not contain a query string or fragment")
		}
		if u.User != nil {
			return errors.New("base_url must not contain credentials")
		}
	} else {
		if c.BaseURL != "" {
			u, err := url.Parse(c.BaseURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return errors.New("base_url must be an http(s):// URL")
			}
			if u.User != nil {
				return errors.New("base_url must not contain credentials")
			}
		}
	}
	return nil
}

// IsProduction reports whether the server runs in production mode.
func (c *Config) IsProduction() bool { return c.Env == "production" }

// IsHTTPS reports whether public URLs are served over HTTPS.
func (c *Config) IsHTTPS() bool {
	return strings.HasPrefix(c.BaseURL, "https://") || c.TLS.Mode == "direct"
}

// Prefixes parses TrustedProxies into netip prefixes. Bare IPs become /32 or /128.
func (c *Config) Prefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(c.TrustedProxies))
	for _, p := range c.TrustedProxies {
		if pfx, err := parsePrefix(p); err == nil {
			out = append(out, pfx)
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", s)
		}
		return pfx.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP %q", s)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// loadConfigData reads a single YAML file or merges every .yaml/.yml file in a
// directory in lexical order (later files win), enabling config.d style splits.
func loadConfigData(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	if !info.IsDir() {
		return os.ReadFile(path)
	}
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, fmt.Errorf("read config dir: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(e.Name()))
		if ext == ".yaml" || ext == ".yml" {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, errors.New("config directory contains no .yaml or .yml files")
	}
	merged := map[string]any{}
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(path, name))
		if err != nil {
			return nil, fmt.Errorf("read config: %w", err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", name, err)
		}
		mergeMaps(merged, doc)
	}
	return yaml.Marshal(merged)
}

func mergeMaps(dst, src map[string]any) {
	for k, v := range src {
		if vm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				mergeMaps(dm, vm)
				continue
			}
		}
		dst[k] = v
	}
}
