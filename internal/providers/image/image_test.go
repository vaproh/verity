package image

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

type fakeAssets struct {
	cats     []string
	assets   map[string][]providers.AssetInfo
	emptyURL bool
}

func newFakeAssets(perCat int, cats ...string) *fakeAssets {
	if len(cats) == 0 {
		cats = append([]string(nil), domain.ImageCategories...)
	}
	f := &fakeAssets{cats: cats, assets: map[string][]providers.AssetInfo{}}
	for _, c := range cats {
		for i := 0; i < perCat; i++ {
			id := fmt.Sprintf("%s-%02d", c, i)
			f.assets[c] = append(f.assets[c], providers.AssetInfo{
				ID:       id,
				Category: c,
				Label:    id,
				URL:      fmt.Sprintf("https://cdn.test/%s/%02d.png", c, i),
			})
		}
	}
	return f
}

func (f *fakeAssets) Pick(ctx context.Context, siteID string, categories, packs []string, limit int) ([]providers.AssetInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cats := categories
	if len(cats) == 0 {
		cats = f.cats
	}
	var out []providers.AssetInfo
	for _, c := range cats {
		for _, a := range f.assets[c] {
			if f.emptyURL {
				a.URL = ""
			}
			out = append(out, a)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeAssets) Categories(ctx context.Context, siteID string, packs []string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return append([]string(nil), f.cats...), nil
}

func makeInput(mode string, grid int, strength string, maxAttempts int, src providers.AssetSource, base string) providers.CreateInput {
	return providers.CreateInput{
		ChallengeID:  "chl_img",
		SiteID:       "site_1",
		SessionID:    "ses_1",
		Strength:     strength,
		Assets:       src,
		AssetBaseURL: base,
		Config: domain.ChallengeConfig{
			Image: domain.ImageConfig{
				Mode:        mode,
				Categories:  append([]string(nil), domain.ImageCategories...),
				GridSize:    grid,
				MaxAttempts: maxAttempts,
			},
		},
	}
}

func create(t *testing.T, in providers.CreateInput) (*providers.CreateResult, publicPayload, []byte) {
	t.Helper()
	res, err := New().Create(context.Background(), in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	pubJSON, err := json.Marshal(res.Public)
	if err != nil {
		t.Fatal(err)
	}
	var pub publicPayload
	if err := json.Unmarshal(pubJSON, &pub); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(pubJSON), `"answer"`) {
		t.Fatalf("public payload contains answer key: %s", pubJSON)
	}
	return res, pub, pubJSON
}

var cdnRe = regexp.MustCompile(`^https://cdn\.test/([^/]+)/([^/]+)\.png$`)

func assetCat(t *testing.T, tileURL string) string {
	t.Helper()
	m := cdnRe.FindStringSubmatch(tileURL)
	if m == nil {
		t.Fatalf("unexpected tile URL %q", tileURL)
	}
	return m[1]
}

func checkTiles(t *testing.T, pub publicPayload, wantCount, wantCols int) map[string]tile {
	t.Helper()
	if len(pub.Tiles) != wantCount {
		t.Fatalf("tiles=%d want %d", len(pub.Tiles), wantCount)
	}
	if pub.Columns != wantCols {
		t.Errorf("columns=%d want %d", pub.Columns, wantCols)
	}
	if pub.Prompt == "" {
		t.Error("empty prompt")
	}
	byID := map[string]tile{}
	for i, tl := range pub.Tiles {
		wantID := fmt.Sprintf("t%d", i)
		if tl.ID != wantID {
			t.Errorf("tile[%d].id=%q want %q", i, tl.ID, wantID)
		}
		if tl.Image == "" {
			t.Errorf("tile %s has empty image", tl.ID)
		}
		if _, dup := byID[tl.ID]; dup {
			t.Errorf("duplicate tile id %q", tl.ID)
		}
		byID[tl.ID] = tl
	}
	return byID
}

func answerFromSecret(t *testing.T, res *providers.CreateResult) []string {
	t.Helper()
	sec := res.Secret.(secretPayload)
	if len(sec.Answer) == 0 {
		t.Fatal("secret answer empty")
	}
	return sec.Answer
}

func checkSelectCategory(t *testing.T, res *providers.CreateResult, pub publicPayload) {
	t.Helper()
	n := len(pub.Tiles)
	wantCols := 3
	if n == 4 {
		wantCols = 2
	}
	byID := checkTiles(t, pub, n, wantCols)
	if pub.Mode != "select_category" {
		t.Fatalf("mode=%q", pub.Mode)
	}
	if pub.Category == "" {
		t.Fatal("missing category")
	}
	if pub.Prompt != "Select all "+pub.Category {
		t.Errorf("prompt=%q", pub.Prompt)
	}
	seenURL := map[string]bool{}
	for _, tl := range pub.Tiles {
		if seenURL[tl.Image] {
			t.Errorf("duplicate image in select_category: %s", tl.Image)
		}
		seenURL[tl.Image] = true
	}
	ans := answerFromSecret(t, res)
	wantK := 2
	if n == 6 {
		wantK = 3
	} else if n == 9 {
		if len(ans) < 3 || len(ans) > 5 {
			t.Errorf("n=9 answer count=%d, want 3..5", len(ans))
		}
		wantK = len(ans)
	}
	if len(ans) != wantK {
		t.Errorf("answer count=%d want %d", len(ans), wantK)
	}
	ansSet := map[string]bool{}
	for _, id := range ans {
		if _, ok := byID[id]; !ok {
			t.Errorf("answer id %q not in tiles", id)
		}
		if ansSet[id] {
			t.Errorf("duplicate answer id %q", id)
		}
		ansSet[id] = true
	}
	for _, tl := range pub.Tiles {
		cat := assetCat(t, tl.Image)
		if ansSet[tl.ID] && cat != pub.Category {
			t.Errorf("answer tile %s is category %q, want %q", tl.ID, cat, pub.Category)
		}
		if !ansSet[tl.ID] && cat == pub.Category {
			t.Errorf("target tile %s not in answer", tl.ID)
		}
	}
}

func checkOdd(t *testing.T, res *providers.CreateResult, pub publicPayload) {
	t.Helper()
	byID := checkTiles(t, pub, 6, 3)
	if pub.Mode != "odd_one_out" {
		t.Fatalf("mode=%q", pub.Mode)
	}
	if pub.Prompt != "Find the odd one out" {
		t.Errorf("prompt=%q", pub.Prompt)
	}
	if pub.Category != "" {
		t.Errorf("unexpected category %q", pub.Category)
	}
	seenURL := map[string]bool{}
	catCount := map[string]int{}
	for _, tl := range pub.Tiles {
		if seenURL[tl.Image] {
			t.Errorf("duplicate image in odd_one_out: %s", tl.Image)
		}
		seenURL[tl.Image] = true
		catCount[assetCat(t, tl.Image)]++
	}
	ans := answerFromSecret(t, res)
	if len(ans) != 1 {
		t.Fatalf("odd answer=%v", ans)
	}
	tl, ok := byID[ans[0]]
	if !ok {
		t.Fatalf("odd answer tile missing: %v", ans)
	}
	oddCat := assetCat(t, tl.Image)
	if len(catCount) != 2 || catCount[oddCat] != 1 {
		// Fallback categories can add more than one minority if the majority
		// category was exhausted, but with the default fake there are only two.
		t.Errorf("category distribution=%v oddCat=%q", catCount, oddCat)
	}
	for c, n := range catCount {
		if c != oddCat && n != 5 {
			t.Errorf("majority category %q has %d tiles", c, n)
		}
	}
}

func checkPairs(t *testing.T, res *providers.CreateResult, pub publicPayload) {
	t.Helper()
	byID := checkTiles(t, pub, 6, 3)
	if pub.Mode != "pairs" {
		t.Fatalf("mode=%q", pub.Mode)
	}
	if pub.Prompt != "Find the two matching images" {
		t.Errorf("prompt=%q", pub.Prompt)
	}
	urlTiles := map[string][]string{}
	for _, tl := range pub.Tiles {
		urlTiles[tl.Image] = append(urlTiles[tl.Image], tl.ID)
	}
	var dupURL string
	for u, ids := range urlTiles {
		if len(ids) == 2 {
			if dupURL != "" {
				t.Errorf("multiple duplicated images: %s and %s", dupURL, u)
			}
			dupURL = u
		} else if len(ids) != 1 {
			t.Errorf("image %s appears %d times", u, len(ids))
		}
	}
	if dupURL == "" {
		t.Fatal("no duplicated image in pairs")
	}
	ans := answerFromSecret(t, res)
	if len(ans) != 2 {
		t.Fatalf("pairs answer=%v", ans)
	}
	ansSet := map[string]bool{}
	for _, id := range ans {
		if _, ok := byID[id]; !ok {
			t.Fatalf("answer tile %q missing", id)
		}
		ansSet[id] = true
	}
	for _, id := range urlTiles[dupURL] {
		if !ansSet[id] {
			t.Errorf("duplicate tile %q not in answer %v", id, ans)
		}
	}
	if len(ansSet) != 2 {
		t.Errorf("answer ids not distinct: %v", ans)
	}
}

func TestSelectCategoryAllGrids(t *testing.T) {
	src := newFakeAssets(12)
	for _, grid := range []int{4, 6, 9} {
		for i := 0; i < 8; i++ {
			res, pub, _ := create(t, makeInput("select_category", grid, providers.StrengthInteractive, 3, src, "https://host/api/v1/assets"))
			checkSelectCategory(t, res, pub)
			if res.MaxAttempts != 3 {
				t.Errorf("MaxAttempts=%d", res.MaxAttempts)
			}
		}
	}
}

func TestOddOneOutAndPairs(t *testing.T) {
	src := newFakeAssets(12)
	for i := 0; i < 15; i++ {
		res, pub, _ := create(t, makeInput("odd_one_out", 9, providers.StrengthInteractive, 3, src, "https://host/api/v1/assets"))
		checkOdd(t, res, pub)
	}
	for i := 0; i < 15; i++ {
		res, pub, _ := create(t, makeInput("pairs", 9, providers.StrengthInteractive, 3, src, "https://host/api/v1/assets"))
		checkPairs(t, res, pub)
	}
}

func TestMixedMode(t *testing.T) {
	src := newFakeAssets(12)
	seen := map[string]bool{}
	for i := 0; i < 60; i++ {
		res, pub, _ := create(t, makeInput("mixed", 6, providers.StrengthInteractive, 3, src, "https://host/api/v1/assets"))
		seen[pub.Mode] = true
		switch pub.Mode {
		case "select_category":
			checkSelectCategory(t, res, pub)
		case "odd_one_out":
			checkOdd(t, res, pub)
		case "pairs":
			checkPairs(t, res, pub)
		default:
			t.Fatalf("unexpected mixed mode %q", pub.Mode)
		}
	}
	if len(seen) != 3 {
		t.Errorf("mixed did not produce all modes: %v", seen)
	}
}

func TestEmptyURLUsesAssetBaseURL(t *testing.T) {
	src := newFakeAssets(12)
	src.emptyURL = true
	_, pub, _ := create(t, makeInput("select_category", 4, providers.StrengthInteractive, 3, src, "https://host/api/v1/assets/"))
	re := regexp.MustCompile(`^https://host/api/v1/assets/[^/]+/image$`)
	for _, tl := range pub.Tiles {
		if !re.MatchString(tl.Image) {
			t.Errorf("tile image=%q, want base URL path", tl.Image)
		}
		if strings.Contains(tl.Image, "//"+tl.ID) || strings.Contains(tl.Image, "/assets//") {
			t.Errorf("double slash in %q", tl.Image)
		}
	}
}

func TestMaxAttemptsAndStrong(t *testing.T) {
	src := newFakeAssets(12)
	for _, m := range []int{1, 2, 5, 10} {
		res, _, _ := create(t, makeInput("pairs", 6, providers.StrengthInteractive, m, src, "https://host"))
		if res.MaxAttempts != m {
			t.Errorf("MaxAttempts=%d want %d", res.MaxAttempts, m)
		}
	}
	res, _, _ := create(t, makeInput("select_category", 4, providers.StrengthStrong, 4, src, "https://host"))
	if res.MaxAttempts != 4 {
		t.Errorf("strong MaxAttempts=%d want 4", res.MaxAttempts)
	}
}

func TestInsufficientAssetsAndNilSource(t *testing.T) {
	p := New()
	if _, err := p.Create(context.Background(), makeInput("pairs", 6, providers.StrengthInteractive, 3, nil, "")); err == nil {
		t.Error("nil asset source should fail")
	}
	if _, err := p.Create(context.Background(), makeInput("select_category", 4, providers.StrengthInteractive, 3, nil, "")); err == nil {
		t.Error("nil asset source should fail")
	}
	if _, err := p.Create(context.Background(), makeInput("odd_one_out", 6, providers.StrengthInteractive, 3, nil, "")); err == nil {
		t.Error("nil asset source should fail")
	}

	one := newFakeAssets(1, "animals")
	for _, mode := range []string{"select_category", "odd_one_out", "pairs"} {
		if _, err := p.Create(context.Background(), makeInput(mode, 4, providers.StrengthInteractive, 3, one, "https://host")); err == nil {
			t.Errorf("%s with one asset should fail", mode)
		}
	}

	singleCat := newFakeAssets(10, "animals")
	if _, err := p.Create(context.Background(), makeInput("select_category", 4, providers.StrengthInteractive, 3, singleCat, "https://host")); err == nil {
		t.Error("select_category without distractor categories should fail")
	}
	if _, err := p.Create(context.Background(), makeInput("odd_one_out", 6, providers.StrengthInteractive, 3, singleCat, "https://host")); err == nil {
		t.Error("odd_one_out without a second category should fail")
	}
	if _, err := p.Create(context.Background(), makeInput("pairs", 6, providers.StrengthInteractive, 3, singleCat, "https://host")); err != nil {
		t.Errorf("pairs with one category of 10 assets should work: %v", err)
	}

	four := newFakeAssets(2, "animals", "food")
	if _, err := p.Create(context.Background(), makeInput("pairs", 6, providers.StrengthInteractive, 3, four, "https://host")); err == nil {
		t.Error("pairs with only 4 distinct assets should fail")
	}

	empty := &fakeAssets{cats: []string{"animals"}, assets: map[string][]providers.AssetInfo{}}
	if _, err := p.Create(context.Background(), makeInput("select_category", 4, providers.StrengthInteractive, 3, empty, "https://host")); err == nil {
		t.Error("empty assets should fail")
	}
}

func TestVerifyAllModes(t *testing.T) {
	src := newFakeAssets(12)
	p := New()
	for _, tc := range []struct {
		mode string
		grid int
	}{
		{"select_category", 4},
		{"select_category", 6},
		{"odd_one_out", 6},
		{"pairs", 6},
	} {
		res, pub, _ := create(t, makeInput(tc.mode, tc.grid, providers.StrengthInteractive, 3, src, "https://host"))
		sec, _ := json.Marshal(res.Secret)
		ch := &domain.Challenge{Payload: sec}
		ans := answerFromSecret(t, res)

		check := func(raw string) providers.VerifyResult {
			vr, err := p.Verify(context.Background(), providers.VerifyInput{Challenge: ch, Answer: json.RawMessage(raw)})
			if err != nil {
				t.Fatalf("%s verify: %v", tc.mode, err)
			}
			return vr
		}

		// Correct in original order.
		raw, _ := json.Marshal(ans)
		if vr := check(string(raw)); !vr.Correct || vr.Reason != "ok" {
			t.Errorf("%s correct: %+v", tc.mode, vr)
		}
		// Correct in reversed order.
		rev := append([]string(nil), ans...)
		for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
			rev[i], rev[j] = rev[j], rev[i]
		}
		raw, _ = json.Marshal(rev)
		if vr := check(string(raw)); !vr.Correct {
			t.Errorf("%s reversed: %+v", tc.mode, vr)
		}
		// Duplicates dedupe to the same set.
		dups := append(append([]string(nil), ans...), ans...)
		raw, _ = json.Marshal(dups)
		if vr := check(string(raw)); !vr.Correct {
			t.Errorf("%s duplicates: %+v", tc.mode, vr)
		}

		// Wrong sets.
		var wrong []string
		switch tc.mode {
		case "select_category":
			wrong = ans[1:]
			if len(wrong) == len(ans) {
				t.Fatalf("bad select answer")
			}
		case "odd_one_out":
			for _, tl := range pub.Tiles {
				if tl.ID != ans[0] {
					wrong = []string{tl.ID}
					break
				}
			}
		case "pairs":
			wrong = ans[:1]
		}
		raw, _ = json.Marshal(wrong)
		if vr := check(string(raw)); vr.Correct || vr.Reason != "incorrect" {
			t.Errorf("%s missing tile: %+v", tc.mode, vr)
		}
		extra := append(append([]string(nil), ans...), "t99")
		raw, _ = json.Marshal(extra)
		if vr := check(string(raw)); vr.Correct || vr.Reason != "incorrect" {
			t.Errorf("%s extra tile: %+v", tc.mode, vr)
		}
		if vr := check(`[]`); vr.Correct || vr.Reason != "incorrect" {
			t.Errorf("%s empty array: %+v", tc.mode, vr)
		}

		// Malformed answers.
		for _, bad := range []string{`""`, `"t0"`, `0`, `true`, `null`, `{}`, `{"t0":true}`, `[1]`, `["t0",2]`, `[["t0"]]`, ``} {
			if vr := check(bad); vr.Correct || vr.Reason != "malformed" {
				t.Errorf("%s malformed %q: %+v", tc.mode, bad, vr)
			}
		}
	}
}

func TestHashTwinsAreNeverPairedWithinAChallenge(t *testing.T) {
	// A site uploads byte-identical copies of every built-in animal into its
	// own "custom" category (accepted: different owner). No challenge may show
	// two tiles with the same bytes and expect only one of them.
	real := newFakeAssets(22, domain.ImageCategories...)
	f := &fakeAssets{cats: append([]string(nil), real.cats...), assets: map[string][]providers.AssetInfo{}}
	for c, list := range real.assets {
		f.assets[c] = append(f.assets[c], list...)
	}
	f.cats = append(f.cats, "custom")
	for i, a := range real.assets["animals"] {
		f.assets["custom"] = append(f.assets["custom"], providers.AssetInfo{
			ID: fmt.Sprintf("upload-%02d", i), Category: "custom", Label: a.Label,
			URL: fmt.Sprintf("https://cdn.test/uploads/upload-%02d.png", i), Digest: "sha-animal-" + fmt.Sprint(i),
		})
	}
	for c, list := range f.assets {
		if c == "custom" {
			continue
		}
		for i := range list {
			f.assets[c][i].Digest = "sha-" + c + "-" + fmt.Sprint(i)
		}
	}
	// Make the uploaded copies share the built-in hashes.
	for i := range f.assets["custom"] {
		f.assets["custom"][i].Digest = f.assets["animals"][i].Digest
	}

	p := New()
	ctx := context.Background()
	for _, mode := range []string{"select_category", "odd_one_out", "pairs"} {
		for _, grid := range []int{4, 6, 9} {
			for iter := 0; iter < 60; iter++ {
				cfg := domain.DefaultSiteConfig().Challenge
				cfg.Image.Mode = mode
				cfg.Image.GridSize = grid
				cfg.Image.Categories = []string{"animals", "custom"}
				res, err := p.Create(ctx, providers.CreateInput{
					ChallengeID: "chl_test", SiteID: "site_x", Strength: providers.StrengthInteractive,
					Config: cfg, Assets: f, AssetBaseURL: "https://captcha.test/api/v1/assets",
				})
				if err != nil {
					t.Fatalf("%s grid %d: create: %v", mode, grid, err)
				}
				pub, _ := res.Public.(publicPayload)
				// Pair tiles by content: derive the hash each tile renders via its URL.
				byHash := map[string][]string{}
				for _, tile := range pub.Tiles {
					url := tile.Image
					hash := url
					for c, list := range f.assets {
						for _, a := range list {
							if a.URL == url {
								hash = c + "|" + a.Digest
								if a.Digest == "" {
									hash = url
								} else if strings.HasPrefix(url, "https://cdn.test/uploads/") {
									hash = "animal-hash:" + a.Digest
								}
							}
						}
					}
					byHash[hash] = append(byHash[hash], tile.ID)
				}
				sec, _ := res.Secret.(secretPayload)
				answer := map[string]bool{}
				for _, id := range sec.Answer {
					answer[id] = true
				}
				for hash, ids := range byHash {
					if len(ids) < 2 {
						continue
					}
					if mode == "pairs" {
						if len(ids) != 2 {
							t.Fatalf("pairs grid %d: %d tiles share content %s (%v)", grid, len(ids), hash, ids)
						}
						// The duplicated content must be exactly the expected pair.
						inAns := 0
						for _, id := range ids {
							if answer[id] {
								inAns++
							}
						}
						if inAns != 2 {
							t.Fatalf("pairs grid %d: duplicate content %s has %d/2 tiles in the answer (%v)", grid, hash, inAns, ids)
						}
						continue
					}
					t.Fatalf("%s grid %d: %d tiles share identical content %s (%v); only one can be the right answer", mode, grid, len(ids), hash, ids)
				}
			}
		}
	}
}

func TestOpaqueAssetURLsPerTile(t *testing.T) {
	src := newFakeAssets(40)
	in := makeInput("pairs", 6, providers.StrengthStrong, 3, src, "https://host/api/v1/assets")
	calls := 0
	in.AssetURL = func(id string) string {
		calls++
		_ = id
		return "https://host/api/v1/assets/alt_opaque" + strconv.Itoa(calls) + "/image"
	}
	_, pub, _ := create(t, in)
	seen := map[string]bool{}
	for _, tl := range pub.Tiles {
		if !strings.Contains(tl.Image, "alt_opaque") {
			t.Fatalf("tile URL not opaque: %q", tl.Image)
		}
		if strings.Contains(tl.Image, "ast_") {
			t.Fatalf("tile URL leaked asset id: %q", tl.Image)
		}
		if seen[tl.Image] {
			t.Fatalf("duplicate tile URL leaked matching pair: %q", tl.Image)
		}
		seen[tl.Image] = true
	}
	if calls != len(pub.Tiles) {
		t.Fatalf("AssetURL calls = %d, wants %d", calls, len(pub.Tiles))
	}
}

func TestOddOneOutPositionDistribution(t *testing.T) {
	src := newFakeAssets(8, "animals", "food", "nature")
	counts := map[string]int{}
	const rounds = 180
	for i := 0; i < rounds; i++ {
		res, pub, _ := create(t, makeInput("odd_one_out", 9, providers.StrengthInteractive, 3, src, "https://host/api/v1/assets"))
		checkOdd(t, res, pub)
		ans := answerFromSecret(t, res)
		counts[ans[0]]++
	}
	if len(counts) < 6 {
		t.Fatalf("odd-one-out position bias: only %d distinct positions in %d rounds: %v", len(counts), rounds, counts)
	}
	for id, n := range counts {
		if n == 0 || n > rounds*2/5 {
			t.Fatalf("position %s hit %d/%d times, distribution=%v", id, n, rounds, counts)
		}
	}
}
