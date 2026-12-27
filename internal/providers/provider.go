// Package providers defines the challenge provider contract, the provider
// registry and the shared asset lookup interface used by the image provider.
package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/vaproh/verity/internal/domain"
)

// Strength describes how hard the selected challenge should be.
const (
	StrengthInteractive = "interactive"
	StrengthStrong      = "strong"
)

// CreateInput carries everything a provider may use to build a challenge.
// The orchestrator (engine) owns expiry, attempts and persistence.
type CreateInput struct {
	ChallengeID  string
	SiteID       string
	SessionID    string
	Action       string
	Strength     string // StrengthInteractive or StrengthStrong
	ExpiresAt    time.Time
	Now          time.Time
	Config       domain.ChallengeConfig
	Assets       AssetSource // non-nil for the image provider
	AssetBaseURL string      // public prefix for tile image URLs, no trailing slash
	// AssetURL optionally returns an opaque, per-response image URL for an
	// asset id. When nil, AssetBaseURL + "/" + id + "/image" is used.
	AssetURL func(assetID string) string
}

// CreateResult is returned by Provider.Create. Public is sent to the client;
// Secret is persisted server-side and never exposed.
type CreateResult struct {
	Public      any
	Secret      any
	MaxAttempts int
	Difficulty  int
}

// VerifyInput is passed to Provider.Verify. Challenge.Payload holds the
// secret payload produced at creation; PublicPayload is the client payload.
type VerifyInput struct {
	Challenge *domain.Challenge
	Answer    json.RawMessage
	Now       time.Time
}

// VerifyResult reports whether the submitted answer solved the challenge.
type VerifyResult struct {
	Correct bool
	Reason  string // "ok", "incorrect" or "malformed"
}

// Provider is a challenge type. Create and Verify must be safe for concurrent use.
type Provider interface {
	Type() string
	Create(ctx context.Context, in CreateInput) (*CreateResult, error)
	Verify(ctx context.Context, in VerifyInput) (VerifyResult, error)
}

// AssetInfo is an asset descriptor exposed to providers.
type AssetInfo struct {
	ID       string
	Category string
	Label    string
	URL      string // absolute or root-relative URL to the image
	Digest   string // SHA3-512 content hash; identical bytes can exist under different IDs/owners
}

// AssetSource is implemented by the engine on top of the asset store.
type AssetSource interface {
	// Pick returns up to limit random assets available to siteID. When
	// categories is non-empty only those categories are considered; when packs
	// is non-empty only assets belonging to those packs are considered. Assets
	// uploaded by siteID are preferred when enough of them exist.
	Pick(ctx context.Context, siteID string, categories, packs []string, limit int) ([]AssetInfo, error)
	// Categories returns the categories that have at least one asset for
	// siteID, restricted to packs when non-empty.
	Categories(ctx context.Context, siteID string, packs []string) ([]string, error)
}

// Registry is a concurrency-safe set of providers keyed by Type().
type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

func NewRegistry() *Registry {
	return &Registry{providers: map[string]Provider{}}
}

// Register adds a provider. It rejects nil providers, empty or duplicate types.
func (r *Registry) Register(p Provider) error {
	if p == nil {
		return errors.New("providers: cannot register nil provider")
	}
	t := p.Type()
	if t == "" {
		return errors.New("providers: provider has empty type")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.providers[t]; exists {
		return fmt.Errorf("providers: duplicate provider %q", t)
	}
	r.providers[t] = p
	return nil
}

// MustRegister registers all providers and panics on error.
func (r *Registry) MustRegister(ps ...Provider) {
	for _, p := range ps {
		if err := r.Register(p); err != nil {
			panic(err)
		}
	}
}

// Get returns the provider registered under typ.
func (r *Registry) Get(typ string) (Provider, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[typ]
	return p, ok
}

// Types returns the registered provider types in sorted order.
func (r *Registry) Types() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.providers))
	for t := range r.providers {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
