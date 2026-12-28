package domain

import (
	"encoding/json"
	"time"
)

// GateDevice is a manually enrolled native/mobile app client credential.
// Token is a signed device passport shown in the admin console and verified
// by verity-gate; TokenHash is used for lookup and revocation.
type GateDevice struct {
	ID         string     `json:"id"`
	Label      string     `json:"label"`
	Host       string     `json:"host"`
	Mode       string     `json:"mode"` // url or header
	Token      string     `json:"-"`
	TokenHash  string     `json:"-"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
}

// Site is a customer application that embeds the widget.
type Site struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Internal  bool      `json:"-"` // hidden site used only for admin sign-in challenges
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// SiteKey is one key pair of a site. Only the public key and the secret hash
// are stored; the plaintext secret is shown once at creation.
type SiteKey struct {
	ID         string     `json:"id"`
	SiteID     string     `json:"site_id"`
	PublicKey  string     `json:"public_key"`
	SecretHash string     `json:"-"`
	CreatedAt  time.Time  `json:"created_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// Session is a browser session bound to a site. Only the token hash is stored.
type Session struct {
	ID             string
	SiteID         string
	TokenHash      string
	UAHash         string
	IPHash         string
	CreatedAt      time.Time
	LastSeenAt     time.Time
	ExpiresAt      time.Time
	VerifiedCount  int
	ChallengeCount int
	FailedCount    int
}

// Challenge is one issued challenge and its server-side state.
type Challenge struct {
	ID              string
	SiteID          string
	SessionID       string
	Provider        string
	State           ChallengeState
	Action          string
	Hostname        string
	Payload         json.RawMessage // server-side secret data; never sent to clients
	PublicPayload   json.RawMessage // safe payload sent to clients
	Attempts        int
	MaxAttempts     int
	Difficulty      int
	RiskScore       int
	RiskBand        string
	CreatedAt       time.Time
	IssuedAt        *time.Time
	VerifiedAt      *time.Time
	ExpiresAt       time.Time
	VerifyStartedAt *time.Time
	VerifyMS        *int
	UpdatedAt       time.Time
	ClientHash      string // hash of the signed client id this challenge is bound to
	Assurance       int    // assurance level the solved challenge will issue
}

// PublicChallenge is the challenge object returned by the public API.
type PublicChallenge struct {
	ID           string          `json:"id"`
	Type         string          `json:"type"`
	ExpiresAt    int64           `json:"expires_at"`
	ExpiresIn    int             `json:"expires_in"`
	MaxAttempts  int             `json:"max_attempts"`
	AttemptsLeft int             `json:"attempts_left"`
	Payload      json.RawMessage `json:"payload"`
}

// VerificationToken is the server-side record of an issued verification token.
type VerificationToken struct {
	ID            string
	TokenHash     string
	SiteID        string
	ChallengeID   string
	SessionID     string
	Action        string
	Hostname      string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	ConsumedAt    *time.Time
	Provider      string // provider of the originating challenge (joined)
	Assurance     int    // 0 passive, 1 pow, 2 interactive, 3 strong
	BindRemoteIP  string // off | exact | subnet
	RemoteIPHash  string
	Access        string // "" normal, "full" | "limited" (policy tokens)
	AgentClass    string
	AgentCrawler  string
	AgentVerified bool
}

// IntegrityMarker is an admin-created canary used by integrity checks.
type IntegrityMarker struct {
	ID        string     `json:"id"`
	SiteID    string     `json:"site_id"`
	Label     string     `json:"label"`
	Kind      string     `json:"kind"` // field | link | marker
	TokenHash string     `json:"-"`
	Token     string     `json:"token,omitempty"`
	URL       string     `json:"url,omitempty"`
	Hits      int        `json:"hits"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// Asset is an image available to the image provider.
type Asset struct {
	ID         string    `json:"id"`
	SiteID     *string   `json:"site_id"`
	Pack       string    `json:"pack"`
	Category   string    `json:"category"`
	Label      string    `json:"label"`
	MIME       string    `json:"mime"`
	Width      int       `json:"width"`
	Height     int       `json:"height"`
	SizeBytes  int64     `json:"size_bytes"`
	Digest     string    `json:"digest,omitempty"`
	StorageKey string    `json:"-"`
	License    string    `json:"license,omitempty"`
	Provenance string    `json:"provenance,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	Builtin    bool      `json:"builtin"`
}

// AuditLog is one entry of the append-only admin-visible audit trail.
type AuditLog struct {
	ID      int64           `json:"id"`
	TS      time.Time       `json:"ts"`
	SiteID  string          `json:"site_id,omitempty"`
	Actor   string          `json:"actor"`
	Event   string          `json:"event"`
	Level   string          `json:"level"`
	Message string          `json:"message,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// RateLimitEvent records throttling and abuse signals keyed by a hashed bucket.
type RateLimitEvent struct {
	ID        int64     `json:"id"`
	TS        time.Time `json:"ts"`
	Scope     string    `json:"scope"`
	BucketKey string    `json:"bucket_key"`
	SiteID    string    `json:"site_id,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// RiskDecision is a persisted risk evaluation shown in the dashboard.
type RiskDecision struct {
	TS          time.Time `json:"ts"`
	SiteID      string    `json:"site_id"`
	SessionID   string    `json:"session_id"`
	ChallengeID string    `json:"challenge_id"`
	Action      string    `json:"action"`
	Score       int       `json:"score"`
	Band        string    `json:"band"`
	Signals     []Signal  `json:"signals"`
	Summary     string    `json:"summary,omitempty"`
}

// SessionStats are recent per-session counters used by behavior analysis.
type SessionStats struct {
	ChallengeCount10m int
	FailedCount10m    int
}
