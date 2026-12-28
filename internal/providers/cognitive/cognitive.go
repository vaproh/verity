// Package cognitive implements procedural, vision-agent-resistant visual
// puzzles: hidden_clicks, path_trace, rotate_match, click_order, dot_count,
// block_fit, slider_fit and sequence_recall.
package cognitive

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strconv"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

const (
	familyHiddenClicks   = "hidden_clicks"
	familyPathTrace      = "path_trace"
	familyRotateMatch    = "rotate_match"
	familyClickOrder     = "click_order"
	familyDotCount       = "dot_count"
	familyBlockFit       = "block_fit"
	familySliderFit      = "slider_fit"
	familySequenceRecall = "sequence_recall"

	toleranceHiddenClicksPx = 16.0
	tolerancePathTracePx    = 26.0
	toleranceClickOrderPx   = 18.0
	defaultRotateTolerance  = 7.0

	defaultBlockFitOptions = 4
)

var allFamilies = []string{
	familyHiddenClicks, familyPathTrace, familyRotateMatch,
	familyClickOrder, familyDotCount, familyBlockFit, familySliderFit,
	familySequenceRecall,
}

// Provider implements providers.Provider for cognitive puzzles.
type Provider struct{}

var _ providers.Provider = (*Provider)(nil)

// New returns a new cognitive puzzle provider.
func New() *Provider { return &Provider{} }

// Type returns the provider identifier.
func (*Provider) Type() string { return domain.ProviderCognitive }

// Create builds one or two independent procedural puzzles and embeds the
// answer material only in the server-side Secret payload.
func (*Provider) Create(ctx context.Context, in providers.CreateInput) (*providers.CreateResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cfg := in.Config.Cognitive
	chain := cfg.Chain
	if chain <= 0 {
		chain = 1
	}
	if chain > 2 {
		chain = 2
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = 3
	}

	families := normalizeFamilies(cfg.Families)
	picked, err := pickFamilies(families, chain)
	if err != nil {
		return nil, fmt.Errorf("cognitive: choose families: %w", err)
	}

	pub := publicPayload{Steps: make([]publicStep, 0, len(picked))}
	sec := secretPayload{Steps: make([]secretStep, 0, len(picked))}
	for stepIndex, family := range picked {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var (
			ps publicStep
			ss secretStep
		)
		switch family {
		case familyHiddenClicks:
			ps, ss, err = generateHiddenClicks()
		case familyPathTrace:
			ps, ss, err = generatePathTrace()
		case familyRotateMatch:
			ps, ss, err = generateRotateMatch()
		case familyClickOrder:
			ps, ss, err = generateClickOrder()
		case familyDotCount:
			ps, ss, err = generateDotCount()
		case familyBlockFit:
			ps, ss, err = generateBlockFit()
		case familySliderFit:
			ps, ss, err = generateSliderFit()
		case familySequenceRecall:
			ps, ss, err = generateSequenceRecall(stepIndex, chain)
		default:
			err = fmt.Errorf("unknown family %q", family)
		}
		if err != nil {
			return nil, fmt.Errorf("cognitive: generate %s: %w", family, err)
		}
		pub.Steps = append(pub.Steps, ps)
		sec.Steps = append(sec.Steps, ss)
	}

	return &providers.CreateResult{
		Public:      pub,
		Secret:      sec,
		MaxAttempts: maxAttempts,
		Difficulty:  0,
	}, nil
}

type publicPayload struct {
	Steps []publicStep `json:"steps"`
}

type publicStep struct {
	Family         string   `json:"family"`
	Kind           string   `json:"kind"`
	Prompt         string   `json:"prompt"`
	Reference      string   `json:"reference,omitempty"`
	Image          string   `json:"image"`
	Piece          string   `json:"piece,omitempty"`
	Width          int      `json:"width"`
	Height         int      `json:"height"`
	PieceWidth     int      `json:"piece_width,omitempty"`
	PieceHeight    int      `json:"piece_height,omitempty"`
	Options        []string `json:"options,omitempty"`
	GridRows       int      `json:"grid_rows,omitempty"`
	GridCols       int      `json:"grid_cols,omitempty"`
	SequenceLength int      `json:"sequence_length,omitempty"`
	DurationMS     int      `json:"duration_ms,omitempty"`
}

type secretPayload struct {
	Steps []secretStep `json:"steps"`
}

type secretStep struct {
	Family      string   `json:"family"`
	Targets     [][2]int `json:"targets,omitempty"`
	Target      *[2]int  `json:"target,omitempty"`
	Count       *int     `json:"count,omitempty"`
	Choice      *int     `json:"choice,omitempty"`
	OptionCount int      `json:"option_count,omitempty"`
	Width       int      `json:"width,omitempty"`
	Height      int      `json:"height,omitempty"`
	Angle       int      `json:"angle,omitempty"`
	Tolerance   int      `json:"tolerance,omitempty"`
	Sequence    []int    `json:"sequence,omitempty"`
	GridRows    int      `json:"grid_rows,omitempty"`
	GridCols    int      `json:"grid_cols,omitempty"`
}

func normalizeFamilies(in []string) []string {
	seen := make(map[string]bool, len(allFamilies))
	out := make([]string, 0, len(allFamilies))
	for _, f := range in {
		if !validFamily(f) || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	if len(out) == 0 {
		out = append(out, allFamilies...)
	}
	return out
}

func validFamily(f string) bool {
	for _, fam := range allFamilies {
		if f == fam {
			return true
		}
	}
	return false
}

func pickFamilies(families []string, chain int) ([]string, error) {
	if len(families) == 0 {
		families = allFamilies
	}
	if chain <= 1 {
		idx, err := randIntn(len(families))
		if err != nil {
			return nil, err
		}
		return []string{families[idx]}, nil
	}
	if len(families) == 1 {
		return []string{families[0], families[0]}, nil
	}
	shuffled := append([]string(nil), families...)
	if err := shuffleSlice(len(shuffled), func(i, j int) {
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	}); err != nil {
		return nil, err
	}
	return []string{shuffled[0], shuffled[1]}, nil
}

// Verify checks a submitted answer against the secret generated at Create.
func (*Provider) Verify(ctx context.Context, in providers.VerifyInput) (providers.VerifyResult, error) {
	if err := ctx.Err(); err != nil {
		return providers.VerifyResult{}, err
	}
	if in.Challenge == nil {
		return providers.VerifyResult{}, errors.New("cognitive: missing challenge")
	}

	var sec secretPayload
	if err := decodeStrictJSON(in.Challenge.Payload, &sec); err != nil {
		return providers.VerifyResult{}, fmt.Errorf("cognitive: decode secret: %w", err)
	}
	if err := validateSecret(sec); err != nil {
		return providers.VerifyResult{}, fmt.Errorf("cognitive: invalid secret: %w", err)
	}

	return verifyAnswer(sec, in.Answer)
}

func validateSecret(sec secretPayload) error {
	if len(sec.Steps) == 0 {
		return errors.New("secret has no steps")
	}
	for i, st := range sec.Steps {
		switch st.Family {
		case familyHiddenClicks:
			if len(st.Targets) == 0 || st.Width <= 0 || st.Height <= 0 {
				return fmt.Errorf("step %d: invalid hidden_clicks secret", i)
			}
		case familyPathTrace:
			if st.Target == nil || st.Width <= 0 || st.Height <= 0 {
				return fmt.Errorf("step %d: invalid path_trace secret", i)
			}
		case familyRotateMatch:
			if st.Tolerance < 0 {
				return fmt.Errorf("step %d: invalid rotate_match tolerance", i)
			}
		case familyClickOrder:
			if len(st.Targets) == 0 || st.Width <= 0 || st.Height <= 0 {
				return fmt.Errorf("step %d: invalid click_order secret", i)
			}
			seen := make(map[[2]int]bool, len(st.Targets))
			for _, t := range st.Targets {
				if t[0] < 0 || t[0] >= st.Width || t[1] < 0 || t[1] >= st.Height || seen[t] {
					return fmt.Errorf("step %d: invalid click_order target %v", i, t)
				}
				seen[t] = true
			}
		case familyDotCount:
			if st.Count == nil || *st.Count < 0 || st.Width <= 0 || st.Height <= 0 {
				return fmt.Errorf("step %d: invalid dot_count secret", i)
			}
		case familyBlockFit:
			if st.Choice == nil {
				return fmt.Errorf("step %d: invalid block_fit choice", i)
			}
			optionCount := st.OptionCount
			if optionCount == 0 {
				optionCount = defaultBlockFitOptions
			}
			if optionCount < 1 || optionCount > 16 || *st.Choice < 0 || *st.Choice >= optionCount {
				return fmt.Errorf("step %d: invalid block_fit secret", i)
			}
		case familySliderFit:
			if st.Target == nil || st.Width <= 0 || st.Height <= 0 || st.Tolerance <= 0 {
				return fmt.Errorf("step %d: invalid slider_fit secret", i)
			}
			if st.Target[0] < 0 || st.Target[0] >= st.Width || st.Target[1] < 0 || st.Target[1] >= st.Height {
				return fmt.Errorf("step %d: invalid slider_fit target %v", i, *st.Target)
			}
		case familySequenceRecall:
			if st.GridRows <= 0 || st.GridCols <= 0 {
				return fmt.Errorf("step %d: invalid sequence_recall grid", i)
			}
			if len(st.Sequence) < 2 || len(st.Sequence) > 9 {
				return fmt.Errorf("step %d: invalid sequence_recall length %d", i, len(st.Sequence))
			}
			total := st.GridRows * st.GridCols
			seen := make(map[int]bool, len(st.Sequence))
			for _, idx := range st.Sequence {
				if idx < 0 || idx >= total || seen[idx] {
					return fmt.Errorf("step %d: invalid sequence_recall index %d", i, idx)
				}
				seen[idx] = true
			}
		default:
			return fmt.Errorf("step %d: unknown family %q", i, st.Family)
		}
	}
	return nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return errors.New("empty JSON")
	}
	if trimmed[0] != '{' {
		return errors.New("not a JSON object")
	}
	return json.Unmarshal(trimmed, dst)
}

// verifyAnswer parses the answer JSON and checks every step. Malformed answers
// yield Reason "malformed" with a nil error; well-formed wrong answers yield
// Reason "incorrect".
func verifyAnswer(sec secretPayload, raw []byte) (providers.VerifyResult, error) {
	steps, ok := parseAnswerSteps(sec, raw)
	if !ok {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}

	allCorrect := true
	for i, ss := range sec.Steps {
		ans := steps[i]
		switch ss.Family {
		case familyHiddenClicks:
			if len(ans.points) != len(ss.Targets) ||
				!matchHiddenClicks(ss.Targets, ss.Width, ss.Height, ans.points) {
				allCorrect = false
			}
		case familyPathTrace:
			if len(ans.points) != 1 ||
				!matchSinglePoint(*ss.Target, ss.Width, ss.Height, ans.points[0], tolerancePathTracePx) {
				allCorrect = false
			}
		case familyRotateMatch:
			tol := float64(ss.Tolerance)
			if ss.Tolerance <= 0 {
				tol = defaultRotateTolerance
			}
			if !matchAngle(float64(ss.Angle), tol, ans.angle) {
				allCorrect = false
			}
		case familyClickOrder:
			if len(ans.points) != len(ss.Targets) ||
				!matchClickOrder(ss.Targets, ss.Width, ss.Height, ans.points, toleranceClickOrderPx) {
				allCorrect = false
			}
		case familyDotCount:
			if !ans.hasCount || ss.Count == nil || ans.count != *ss.Count {
				allCorrect = false
			}
		case familyBlockFit:
			if !ans.hasChoice || ss.Choice == nil || ans.choice != *ss.Choice {
				allCorrect = false
			}
		case familySliderFit:
			tol := float64(ss.Tolerance)
			if tol <= 0 {
				tol = sliderFitTolerance
			}
			if !ans.hasX || ss.Target == nil ||
				math.Abs(ans.x*float64(ss.Width)-float64(ss.Target[0])) > tol+1e-9 {
				allCorrect = false
			}
		case familySequenceRecall:
			if !ans.hasSequence || !equalIntSequences(ss.Sequence, ans.sequence) {
				allCorrect = false
			}
		default:
			return providers.VerifyResult{}, fmt.Errorf("cognitive: unknown family %q", ss.Family)
		}
	}

	if !allCorrect {
		return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
	}
	return providers.VerifyResult{Correct: true, Reason: "ok"}, nil
}

type answerStep struct {
	points      [][2]float64
	angle       float64
	count       int
	hasCount    bool
	choice      int
	hasChoice   bool
	x           float64
	hasX        bool
	sequence    []int
	hasSequence bool
}

func parseAnswerSteps(sec secretPayload, raw []byte) ([]answerStep, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var top struct {
		Steps []json.RawMessage `json:"steps"`
	}
	if err := json.Unmarshal(trimmed, &top); err != nil || top.Steps == nil {
		return nil, false
	}
	if len(top.Steps) != len(sec.Steps) {
		return nil, false
	}

	out := make([]answerStep, len(sec.Steps))
	for i, ss := range sec.Steps {
		rawStep := bytes.TrimSpace(top.Steps[i])
		if len(rawStep) == 0 || rawStep[0] != '{' {
			return nil, false
		}
		key, rawValue, ok := parseSingleKeyObject(rawStep)
		if !ok {
			return nil, false
		}
		switch ss.Family {
		case familyHiddenClicks, familyPathTrace, familyClickOrder:
			if key != "points" {
				return nil, false
			}
			pts, ok := parsePoints(rawValue)
			if !ok {
				return nil, false
			}
			out[i].points = pts
		case familyRotateMatch:
			if key != "angle" {
				return nil, false
			}
			angle, ok := parseNumber(rawValue)
			if !ok {
				return nil, false
			}
			out[i].angle = angle
		case familyDotCount:
			if key != "count" {
				return nil, false
			}
			n, ok := parseNonNegInt(rawValue)
			if !ok {
				return nil, false
			}
			out[i].count = n
			out[i].hasCount = true
		case familyBlockFit:
			if key != "choice" {
				return nil, false
			}
			n, ok := parseNonNegInt(rawValue)
			if !ok {
				return nil, false
			}
			out[i].choice = n
			out[i].hasChoice = true
		case familySliderFit:
			if key != "x" {
				return nil, false
			}
			x, ok := parseNumber(rawValue)
			if !ok || x < 0 || x > 1 {
				return nil, false
			}
			out[i].x = x
			out[i].hasX = true
		case familySequenceRecall:
			if key != "sequence" {
				return nil, false
			}
			seq, ok := parseNonNegIntArray(rawValue)
			if !ok {
				return nil, false
			}
			out[i].sequence = seq
			out[i].hasSequence = true
		default:
			return nil, false
		}
	}
	return out, true
}

// parseSingleKeyObject accepts exactly one key/value pair in a JSON object,
// rejecting duplicate keys and trailing data.
func parseSingleKeyObject(raw []byte) (string, json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return "", nil, false
	}
	var (
		key   string
		value json.RawMessage
		count int
	)
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return "", nil, false
		}
		k, ok := kt.(string)
		if !ok {
			return "", nil, false
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return "", nil, false
		}
		key, value = k, v
		count++
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || count != 1 {
		return "", nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return "", nil, false
	}
	return key, value, true
}

// parseNonNegInt accepts only a JSON non-negative integer literal, rejecting
// booleans, floats (including 3.0/1e2), negatives, strings and overflow.
func parseNonNegInt(raw []byte) (int, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return 0, false
	}
	if len(t) > 1 && t[0] == '0' {
		return 0, false
	}
	for _, b := range t {
		if b < '0' || b > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(string(t))
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func parseNonNegIntArray(raw []byte) ([]int, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '[' {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(t, &items); err != nil {
		return nil, false
	}
	out := make([]int, 0, len(items))
	for _, item := range items {
		n, ok := parseNonNegInt(item)
		if !ok {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func equalIntSequences(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func parsePoints(raw []byte) ([][2]float64, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || t[0] != '[' {
		return nil, false
	}
	var items []json.RawMessage
	if err := json.Unmarshal(t, &items); err != nil {
		return nil, false
	}
	pts := make([][2]float64, 0, len(items))
	for _, item := range items {
		pairRaw := bytes.TrimSpace(item)
		if len(pairRaw) == 0 || pairRaw[0] != '[' {
			return nil, false
		}
		var pair []json.RawMessage
		if err := json.Unmarshal(pairRaw, &pair); err != nil || len(pair) != 2 {
			return nil, false
		}
		x, ok := parseNumber(pair[0])
		if !ok {
			return nil, false
		}
		y, ok := parseNumber(pair[1])
		if !ok {
			return nil, false
		}
		if x < 0 || x > 1 || y < 0 || y > 1 {
			return nil, false
		}
		pts = append(pts, [2]float64{x, y})
	}
	return pts, true
}

func parseNumber(raw []byte) (float64, bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return 0, false
	}
	if !(t[0] == '-' || (t[0] >= '0' && t[0] <= '9')) {
		return 0, false
	}
	var v float64
	if err := json.Unmarshal(t, &v); err != nil {
		return 0, false
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

// matchHiddenClicks requires a one-to-one matching of every target to a
// distinct normalized submitted point within toleranceHiddenClicksPx pixels.
func matchHiddenClicks(targets [][2]int, width, height int, pts [][2]float64) bool {
	n := len(targets)
	if len(pts) != n {
		return false
	}
	// Bipartite adjacency: point i can solve target t.
	adj := make([][]int, n)
	for t, target := range targets {
		for i, pt := range pts {
			if pointNearTarget(target, width, height, pt, toleranceHiddenClicksPx) {
				adj[t] = append(adj[t], i)
			}
		}
		if len(adj[t]) == 0 {
			return false
		}
	}

	pointMatch := make([]int, n)
	for i := range pointMatch {
		pointMatch[i] = -1
	}
	var augment func(t int, seen []bool) bool
	augment = func(t int, seen []bool) bool {
		for _, p := range adj[t] {
			if seen[p] {
				continue
			}
			seen[p] = true
			if pointMatch[p] == -1 || augment(pointMatch[p], seen) {
				pointMatch[p] = t
				return true
			}
		}
		return false
	}
	for t := 0; t < n; t++ {
		seen := make([]bool, n)
		if !augment(t, seen) {
			return false
		}
	}
	return true
}

// matchClickOrder requires the exact number of points in the required click
// order, with each point within tol pixels of the corresponding target.
func matchClickOrder(targets [][2]int, width, height int, pts [][2]float64, tol float64) bool {
	if len(pts) != len(targets) {
		return false
	}
	for i, target := range targets {
		if !pointNearTarget(target, width, height, pts[i], tol) {
			return false
		}
	}
	return true
}

func matchSinglePoint(target [2]int, width, height int, pt [2]float64, tol float64) bool {
	return pointNearTarget(target, width, height, pt, tol)
}

func pointNearTarget(target [2]int, width, height int, pt [2]float64, tol float64) bool {
	px := pt[0] * float64(width)
	py := pt[1] * float64(height)
	dx := px - float64(target[0])
	dy := py - float64(target[1])
	return math.Hypot(dx, dy) <= tol+1e-9
}

// matchAngle normalizes both angles to [0,360) and compares their circular
// distance, so values slightly wrapping around 0/360 are accepted.
func matchAngle(target, tol, answer float64) bool {
	a := normalizeAngle(answer)
	t := normalizeAngle(target)
	d := math.Abs(a - t)
	if d > 180 {
		d = 360 - d
	}
	return d <= tol+1e-9
}

func normalizeAngle(a float64) float64 {
	a = math.Mod(a, 360)
	if a < 0 {
		a += 360
	}
	if a >= 360 {
		a = 0
	}
	return a
}

// --- random helpers (crypto/rand) ---

func randIntn(n int) (int, error) {
	if n <= 0 {
		return 0, errors.New("empty random range")
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, err
	}
	return int(v.Int64()), nil
}

func randUnit() (float64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	v := binary.BigEndian.Uint64(b[:]) >> 11
	return float64(v) / float64(uint64(1)<<53), nil
}

func randFloat(lo, hi float64) (float64, error) {
	u, err := randUnit()
	if err != nil {
		return 0, err
	}
	return lo + (hi-lo)*u, nil
}

func shuffleSlice(n int, swap func(i, j int)) error {
	for i := n - 1; i > 0; i-- {
		j, err := randIntn(i + 1)
		if err != nil {
			return err
		}
		swap(i, j)
	}
	return nil
}
