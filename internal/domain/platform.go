package domain

import "time"

// AdminAPIKey is a scoped bearer credential for the admin API. Only the hash
// of the token is stored; the plaintext is shown once at creation.
type AdminAPIKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	TokenHash  string     `json:"-"`
	Scope      string     `json:"scope"` // read | site | full
	SiteID     *string    `json:"site_id,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// Webhook is an operator-configured event receiver. Secret is the signing
// key and is returned only once at creation.
type Webhook struct {
	ID        string    `json:"id"`
	SiteID    *string   `json:"site_id,omitempty"`
	URL       string    `json:"url"`
	Secret    string    `json:"-"`
	Events    []string  `json:"events"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

// ShareLink is a read-only, expiring public snapshot link for one site.
type ShareLink struct {
	ID        string    `json:"id"`
	SiteID    string    `json:"site_id"`
	TokenHash string    `json:"-"`
	Scope     string    `json:"scope"` // analytics | audit
	Label     string    `json:"label,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// Account is an operator-visible account risk record. AccountHash is a keyed
// site-scoped pseudonym of the operator-supplied account id (never the id).
type Account struct {
	ID          string    `json:"id"`
	SiteID      string    `json:"site_id"`
	AccountHash string    `json:"account_hash"`
	CreatedAt   time.Time `json:"created_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	Flags       []string  `json:"flags"`
}

// FormDestination is the admin-configured forwarding target for the form proxy.
type FormDestination struct {
	SiteID        string    `json:"site_id"`
	DestURL       string    `json:"dest_url"`
	Allowlist     []string  `json:"allowlist"`
	ForwardSecret string    `json:"forward_secret"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}
