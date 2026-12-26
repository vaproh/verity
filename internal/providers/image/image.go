// Package image implements the image selection challenge provider.
package image

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

// Provider implements providers.Provider for image challenges.
type Provider struct{}

var _ providers.Provider = (*Provider)(nil)

// New returns a new image provider.
func New() *Provider { return &Provider{} }

// Type returns the provider identifier.
func (*Provider) Type() string { return domain.ProviderImage }

type tile struct {
	ID    string `json:"id"`
	Image string `json:"image"`
}

type publicPayload struct {
	Mode     string `json:"mode"`
	Category string `json:"category,omitempty"`
	Prompt   string `json:"prompt"`
	Columns  int    `json:"columns"`
	Tiles    []tile `json:"tiles"`
}

type secretPayload struct {
	Mode   string   `json:"mode"`
	Answer []string `json:"answer"`
}

// assetCache memoizes per-category asset picks within one Create call.
type assetCache struct {
	ctx    context.Context
	src    providers.AssetSource
	siteID string
	packs  []string
	items  map[string][]providers.AssetInfo
}

func (c *assetCache) get(cat string) ([]providers.AssetInfo, error) {
	if v, ok := c.items[cat]; ok {
		return v, nil
	}
	picked, err := c.src.Pick(c.ctx, c.siteID, []string{cat}, c.packs, 24)
	if err != nil {
		return nil, fmt.Errorf("image: pick assets for %q: %w", cat, err)
	}
	seenID := map[string]bool{}
	seenURL := map[string]bool{}
	seenSHA := map[string]bool{}
	clean := make([]providers.AssetInfo, 0, len(picked))
	for _, a := range picked {
		if a.ID == "" {
			continue
		}
		key := a.URL
		if key == "" {
			key = a.ID
		}
		if seenID[a.ID] || seenURL[key] || (a.SHA256 != "" && seenSHA[a.SHA256]) {
			continue
		}
		seenID[a.ID] = true
		seenURL[key] = true
		if a.SHA256 != "" {
			seenSHA[a.SHA256] = true
		}
		clean = append(clean, a)
	}
	c.items[cat] = clean
	return clean, nil
}

// Create builds one of the three image challenge modes.
func (*Provider) Create(ctx context.Context, in providers.CreateInput) (*providers.CreateResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if in.Assets == nil {
		return nil, errors.New("image: asset source unavailable")
	}
	cfg := in.Config.Image
	mode := cfg.Mode
	switch mode {
	case "select_category", "odd_one_out", "pairs":
	case "", "mixed":
		modes := []string{"select_category", "odd_one_out", "pairs"}
		idx, err := randInt(len(modes))
		if err != nil {
			return nil, fmt.Errorf("image: choose mode: %w", err)
		}
		mode = modes[idx]
	default:
		return nil, fmt.Errorf("image: unsupported mode %q", mode)
	}

	avail, err := in.Assets.Categories(ctx, in.SiteID, cfg.Packs)
	if err != nil {
		return nil, fmt.Errorf("image: list categories: %w", err)
	}
	availSet := map[string]bool{}
	for _, c := range avail {
		if c != "" {
			availSet[c] = true
		}
	}
	preferred := make([]string, 0, len(cfg.Categories))
	seenCat := map[string]bool{}
	for _, c := range cfg.Categories {
		if availSet[c] && !seenCat[c] {
			seenCat[c] = true
			preferred = append(preferred, c)
		}
	}
	others := make([]string, 0, len(avail))
	for _, c := range avail {
		if c != "" && !seenCat[c] {
			seenCat[c] = true
			others = append(others, c)
		}
	}
	if len(preferred) == 0 {
		return nil, errors.New("image: no configured categories have assets")
	}

	cache := &assetCache{ctx: ctx, src: in.Assets, siteID: in.SiteID, packs: cfg.Packs, items: map[string][]providers.AssetInfo{}}
	baseURL := strings.TrimRight(in.AssetBaseURL, "/")
	canonicalURL := func(a providers.AssetInfo) string {
		if a.URL != "" {
			return a.URL
		}
		return baseURL + "/" + a.ID + "/image"
	}
	imageURL := func(a providers.AssetInfo) string {
		if in.AssetURL != nil && a.ID != "" {
			return in.AssetURL(a.ID)
		}
		if a.URL != "" {
			return a.URL
		}
		return canonicalURL(a)
	}
	// imageKey identifies the visible content. Byte-identical uploads can exist
	// under different IDs or owners (e.g. an upload copying a built-in), so all
	// within-challenge uniqueness checks use the content hash when available.
	imageKey := func(a providers.AssetInfo) string {
		if a.SHA256 != "" {
			return "sha:" + a.SHA256
		}
		return "url:" + canonicalURL(a)
	}

	maxAttempts := cfg.MaxAttempts
	if maxAttempts < 1 {
		maxAttempts = 3
	}

	var (
		cols     int
		tiles    []tile
		answer   []string
		prompt   string
		category string
	)

	switch mode {
	case "select_category":
		n := cfg.GridSize
		if n != 4 && n != 6 && n != 9 {
			return nil, fmt.Errorf("image: unsupported grid size %d", n)
		}
		cols = 3
		if n == 4 {
			cols = 2
		}
		k := 2
		switch n {
		case 6:
			k = 3
		case 9:
			off, err := randInt(3)
			if err != nil {
				return nil, fmt.Errorf("image: rand: %w", err)
			}
			k = 3 + off
		}

		candidates, err := shuffledCopy(preferred)
		if err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		var targetCat string
		var targetAssets []providers.AssetInfo
		for _, cat := range candidates {
			assets, err := cache.get(cat)
			if err != nil {
				return nil, err
			}
			if len(assets) >= k {
				targetCat = cat
				targetAssets = assets
				break
			}
		}
		if targetCat == "" {
			return nil, fmt.Errorf("image: no category has enough assets for %d targets", k)
		}
		if err := shuffle(targetAssets); err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		targets := make([]providers.AssetInfo, 0, k)
		usedID := map[string]bool{}
		usedKey := map[string]bool{}
		for _, a := range targetAssets {
			if usedID[a.ID] || usedKey[imageKey(a)] {
				continue
			}
			targets = append(targets, a)
			usedID[a.ID] = true
			usedKey[imageKey(a)] = true
			if len(targets) == k {
				break
			}
		}
		if len(targets) < k {
			return nil, fmt.Errorf("image: category %q has fewer than %d distinct images", targetCat, k)
		}

		pool := make([]providers.AssetInfo, 0, 64)
		distractCats, err := shuffledCopy(preferred)
		if err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		extra, err := shuffledCopy(others)
		if err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		distractCats = append(distractCats, extra...)
		for _, cat := range distractCats {
			if cat == targetCat {
				continue
			}
			assets, err := cache.get(cat)
			if err != nil {
				return nil, err
			}
			for _, a := range assets {
				if usedID[a.ID] || usedKey[imageKey(a)] {
					continue
				}
				pool = append(pool, a)
			}
		}
		if err := shuffle(pool); err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		need := n - k
		if len(pool) < need {
			return nil, fmt.Errorf("image: insufficient distractor assets: need %d, got %d", need, len(pool))
		}
		distractors := pool[:need]

		type marked struct {
			asset  providers.AssetInfo
			target bool
		}
		entries := make([]marked, 0, n)
		for _, a := range targets {
			entries = append(entries, marked{asset: a, target: true})
		}
		for _, a := range distractors {
			entries = append(entries, marked{asset: a})
		}
		if err := shuffle(entries); err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		tiles = make([]tile, 0, n)
		answer = make([]string, 0, k)
		for i, e := range entries {
			id := fmt.Sprintf("t%d", i)
			tiles = append(tiles, tile{ID: id, Image: imageURL(e.asset)})
			if e.target {
				answer = append(answer, id)
			}
		}
		prompt = "Select all " + targetCat
		category = targetCat

	case "odd_one_out":
		cols = 3
		majorCats, err := shuffledCopy(preferred)
		if err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		oddCatsPool := append(append([]string(nil), preferred...), others...)
		if err := shuffle(oddCatsPool); err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		var majority []providers.AssetInfo
		var odd providers.AssetInfo
		found := false
		for _, cat := range majorCats {
			assets, err := cache.get(cat)
			if err != nil {
				return nil, err
			}
			if len(assets) < 5 {
				continue
			}
			if err := shuffle(assets); err != nil {
				return nil, fmt.Errorf("image: shuffle: %w", err)
			}
			maj := make([]providers.AssetInfo, 0, 5)
			majKeys := map[string]bool{}
			for _, a := range assets {
				if majKeys[imageKey(a)] {
					continue
				}
				maj = append(maj, a)
				majKeys[imageKey(a)] = true
				if len(maj) == 5 {
					break
				}
			}
			if len(maj) < 5 {
				continue
			}
			for _, oc := range oddCatsPool {
				if oc == cat {
					continue
				}
				oddAssets, err := cache.get(oc)
				if err != nil {
					return nil, err
				}
				for _, a := range oddAssets {
					if majKeys[imageKey(a)] {
						continue
					}
					majority = maj
					odd = a
					found = true
					break
				}
				if found {
					break
				}
			}
			if found {
				break
			}
		}
		if !found {
			return nil, errors.New("image: insufficient assets for odd_one_out")
		}
		type marked struct {
			asset providers.AssetInfo
			odd   bool
		}
		entries := make([]marked, 0, 6)
		for _, a := range majority {
			entries = append(entries, marked{asset: a})
		}
		entries = append(entries, marked{asset: odd, odd: true})
		if err := shuffle(entries); err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		tiles = make([]tile, 0, 6)
		for i, e := range entries {
			id := fmt.Sprintf("t%d", i)
			tiles = append(tiles, tile{ID: id, Image: imageURL(e.asset)})
			if e.odd {
				answer = []string{id}
			}
		}
		prompt = "Find the odd one out"

	case "pairs":
		cols = 3
		allCats := append(append([]string(nil), preferred...), others...)
		if err := shuffle(allCats); err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		pool := make([]providers.AssetInfo, 0, 64)
		seenID := map[string]bool{}
		seenKey := map[string]bool{}
		for _, cat := range allCats {
			assets, err := cache.get(cat)
			if err != nil {
				return nil, err
			}
			for _, a := range assets {
				if seenID[a.ID] || seenKey[imageKey(a)] {
					continue
				}
				seenID[a.ID] = true
				seenKey[imageKey(a)] = true
				pool = append(pool, a)
			}
		}
		if len(pool) < 5 {
			return nil, fmt.Errorf("image: insufficient assets for pairs: need 5 distinct, got %d", len(pool))
		}
		if err := shuffle(pool); err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		dup := pool[0]
		othersAssets := pool[1:5]
		type marked struct {
			asset providers.AssetInfo
			dup   bool
		}
		entries := make([]marked, 0, 6)
		entries = append(entries, marked{asset: dup, dup: true}, marked{asset: dup, dup: true})
		for _, a := range othersAssets {
			entries = append(entries, marked{asset: a})
		}
		if err := shuffle(entries); err != nil {
			return nil, fmt.Errorf("image: shuffle: %w", err)
		}
		tiles = make([]tile, 0, 6)
		answer = make([]string, 0, 2)
		for i, e := range entries {
			id := fmt.Sprintf("t%d", i)
			tiles = append(tiles, tile{ID: id, Image: imageURL(e.asset)})
			if e.dup {
				answer = append(answer, id)
			}
		}
		prompt = "Find the two matching images"
	}

	return &providers.CreateResult{
		Public: publicPayload{
			Mode:     mode,
			Category: category,
			Prompt:   prompt,
			Columns:  cols,
			Tiles:    tiles,
		},
		Secret:      secretPayload{Mode: mode, Answer: answer},
		MaxAttempts: maxAttempts,
	}, nil
}

// Verify accepts an unordered set of tile ids equal to the stored answer set.
func (*Provider) Verify(ctx context.Context, in providers.VerifyInput) (providers.VerifyResult, error) {
	if err := ctx.Err(); err != nil {
		return providers.VerifyResult{}, err
	}
	if in.Challenge == nil {
		return providers.VerifyResult{}, errors.New("image: missing challenge")
	}
	var sec secretPayload
	if err := json.Unmarshal(in.Challenge.Payload, &sec); err != nil {
		return providers.VerifyResult{}, fmt.Errorf("image: decode secret: %w", err)
	}
	if len(sec.Answer) == 0 {
		return providers.VerifyResult{}, errors.New("image: invalid secret payload")
	}
	raw := bytes.TrimSpace(in.Answer)
	if len(raw) == 0 || raw[0] != '[' {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	var got []string
	if err := json.Unmarshal(raw, &got); err != nil {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	want := map[string]bool{}
	for _, id := range sec.Answer {
		want[id] = true
	}
	seen := map[string]bool{}
	for _, id := range got {
		seen[id] = true
	}
	if len(seen) != len(want) {
		return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
	}
	for id := range seen {
		if !want[id] {
			return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
		}
	}
	return providers.VerifyResult{Correct: true, Reason: "ok"}, nil
}

func randInt(n int) (int, error) {
	if n <= 0 {
		return 0, errors.New("empty range")
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

func shuffle[T any](s []T) error {
	for i := len(s) - 1; i > 0; i-- {
		j, err := randInt(i + 1)
		if err != nil {
			return err
		}
		s[i], s[j] = s[j], s[i]
	}
	return nil
}

func shuffledCopy[T any](s []T) ([]T, error) {
	out := append([]T(nil), s...)
	if err := shuffle(out); err != nil {
		return nil, err
	}
	return out, nil
}
