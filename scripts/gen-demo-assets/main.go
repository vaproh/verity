// Command gen-demo-assets renders static sample puzzles for the showcase
// website's interactive cognitive demo (website/demo.html).
//
// It calls the real internal/providers/cognitive provider with chain=1 for
// each of the eight families, writes raster PNGs (and one-shot animated GIFs
// for sequence_recall) to website/assets/demo/, and emits
// website/assets/demo/samples.js with the
// public prompts plus local demo answer keys. Those answer keys are only for
// the browser-only demo — never copy this pattern into a production embed.
//
//	go run ./scripts/gen-demo-assets
//	go run ./scripts/gen-demo-assets -out website/assets/demo -samples 2
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image/gif"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
	"github.com/vaproh/verity/internal/providers/cognitive"
)

var families = []string{
	"hidden_clicks", "path_trace", "rotate_match", "click_order",
	"dot_count", "block_fit", "slider_fit", "sequence_recall",
}

type publicPayload struct {
	Steps []publicStep `json:"steps"`
}

type publicStep struct {
	Family         string   `json:"family"`
	Kind           string   `json:"kind"`
	Prompt         string   `json:"prompt"`
	Reference      string   `json:"reference"`
	Image          string   `json:"image"`
	Piece          string   `json:"piece"`
	Width          int      `json:"width"`
	Height         int      `json:"height"`
	PieceWidth     int      `json:"piece_width"`
	PieceHeight    int      `json:"piece_height"`
	Options        []string `json:"options"`
	GridRows       int      `json:"grid_rows"`
	GridCols       int      `json:"grid_cols"`
	SequenceLength int      `json:"sequence_length"`
	DurationMS     int      `json:"duration_ms"`
}

type secretPayload struct {
	Steps []secretStep `json:"steps"`
}

type secretStep struct {
	Family    string   `json:"family"`
	Targets   [][2]int `json:"targets"`
	Target    *[2]int  `json:"target"`
	Count     *int     `json:"count"`
	Choice    *int     `json:"choice"`
	Width     int      `json:"width"`
	Height    int      `json:"height"`
	Angle     int      `json:"angle"`
	Tolerance int      `json:"tolerance"`
	Sequence  []int    `json:"sequence"`
	GridRows  int      `json:"grid_rows"`
	GridCols  int      `json:"grid_cols"`
}

// demoAnswer mirrors the public step fields plus the local answer key the
// demo validates against in the browser.
type demoAnswer struct {
	Kind        string       `json:"kind"`
	Targets     [][2]float64 `json:"targets,omitempty"`
	Target      *[2]float64  `json:"target,omitempty"`
	TolerancePx float64      `json:"tolerance_px,omitempty"`
	Angle       *int         `json:"angle,omitempty"`
	Tolerance   int          `json:"tolerance,omitempty"`
	Count       *int         `json:"count,omitempty"`
	Choice      *int         `json:"choice,omitempty"`
	TargetX     *float64     `json:"target_x,omitempty"`
	Sequence    []int        `json:"sequence,omitempty"`
}

type demoSample struct {
	ID             string     `json:"id"`
	Family         string     `json:"family"`
	Title          string     `json:"title"`
	Kind           string     `json:"kind"`
	Prompt         string     `json:"prompt"`
	Image          string     `json:"image"`
	Reference      string     `json:"reference,omitempty"`
	Piece          string     `json:"piece,omitempty"`
	Options        []string   `json:"options,omitempty"`
	Width          int        `json:"width"`
	Height         int        `json:"height"`
	RefWidth       int        `json:"ref_width,omitempty"`
	RefHeight      int        `json:"ref_height,omitempty"`
	PieceWidth     int        `json:"piece_width,omitempty"`
	PieceHeight    int        `json:"piece_height,omitempty"`
	GridRows       int        `json:"grid_rows,omitempty"`
	GridCols       int        `json:"grid_cols,omitempty"`
	SequenceLength int        `json:"sequence_length,omitempty"`
	DurationMS     int        `json:"duration_ms,omitempty"`
	PreviewLabel   string     `json:"preview_label"`
	Answer         demoAnswer `json:"answer"`
}

func main() {
	outDir := flag.String("out", "website/assets/demo", "output directory")
	perFamily := flag.Int("samples", 2, "samples per family")
	flag.Parse()
	if *perFamily < 1 || *perFamily > 5 {
		fmt.Fprintln(os.Stderr, "-samples must be between 1 and 5")
		os.Exit(2)
	}
	if err := run(*outDir, *perFamily); err != nil {
		fmt.Fprintf(os.Stderr, "gen-demo-assets: %v\n", err)
		os.Exit(1)
	}
}

func run(outDir string, perFamily int) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	// Clear previously generated demo images/JS so stale files do not linger.
	for _, pattern := range []string{"*.png", "*.gif"} {
		if old, err := filepath.Glob(filepath.Join(outDir, pattern)); err == nil {
			for _, p := range old {
				if err := os.Remove(p); err != nil {
					return err
				}
			}
		}
	}
	provider := cognitive.New()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var samples []demoSample
	for _, family := range families {
		for i := 1; i <= perFamily; i++ {
			sample, err := generate(ctx, provider, outDir, family, i)
			if err != nil {
				return fmt.Errorf("%s sample %d: %w", family, i, err)
			}
			samples = append(samples, sample)
		}
	}

	var buf bytes.Buffer
	buf.WriteString("/* Generated by `go run ./scripts/gen-demo-assets` from the real internal/providers/cognitive provider.\n")
	buf.WriteString("   These answer keys are for the local browser-only demo (website/demo.html) and are public on purpose.\n")
	buf.WriteString("   A production Verity deployment keeps every answer server-side. */\n")
	buf.WriteString("window.VERITY_DEMO_SAMPLES = ")
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(samples); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "samples.js"), buf.Bytes(), 0o644)
}

func generate(ctx context.Context, p *cognitive.Provider, outDir, family string, index int) (demoSample, error) {
	res, err := p.Create(ctx, providers.CreateInput{
		ChallengeID: fmt.Sprintf("demo-%s-%d", family, index),
		Config: domain.ChallengeConfig{
			Cognitive: domain.CognitiveConfig{Families: []string{family}, Chain: 1, MaxAttempts: 3},
		},
	})
	if err != nil {
		return demoSample{}, err
	}
	pubRaw, err := json.Marshal(res.Public)
	if err != nil {
		return demoSample{}, err
	}
	secRaw, err := json.Marshal(res.Secret)
	if err != nil {
		return demoSample{}, err
	}
	var pub publicPayload
	if err := json.Unmarshal(pubRaw, &pub); err != nil {
		return demoSample{}, err
	}
	var sec secretPayload
	if err := json.Unmarshal(secRaw, &sec); err != nil {
		return demoSample{}, err
	}
	if len(pub.Steps) != 1 || len(sec.Steps) != 1 {
		return demoSample{}, fmt.Errorf("expected 1 step, got public=%d secret=%d", len(pub.Steps), len(sec.Steps))
	}
	ps, ss := pub.Steps[0], sec.Steps[0]
	if ps.Family != family || ss.Family != family {
		return demoSample{}, fmt.Errorf("provider returned family %q, want %q", ps.Family, family)
	}

	id := fmt.Sprintf("%s-%d", family, index)
	answer := demoAnswer{Kind: ps.Kind}
	ds := demoSample{
		ID: id, Family: ps.Family, Title: familyTitle(ps.Family), Kind: ps.Kind, Prompt: ps.Prompt,
		Width: ps.Width, Height: ps.Height, Answer: answer,
		PreviewLabel: previewLabel(ps.Family),
	}

	switch ps.Family {
	case "hidden_clicks", "path_trace", "click_order":
		targets := ss.Targets
		if ps.Family == "path_trace" {
			if ss.Target == nil {
				return demoSample{}, errors.New("path_trace missing target")
			}
			targets = [][2]int{*ss.Target}
		}
		if len(targets) == 0 {
			return demoSample{}, fmt.Errorf("%s missing targets", ps.Family)
		}
		norm := make([][2]float64, 0, len(targets))
		for _, t := range targets {
			norm = append(norm, [2]float64{pxNorm(t[0], ps.Width), pxNorm(t[1], ps.Height)})
		}
		answer.Targets = norm
		answer.TolerancePx = map[string]float64{
			"hidden_clicks": 16, "path_trace": 26, "click_order": 18,
		}[ps.Family]
		if ps.Family == "path_trace" {
			answer.Target = &norm[0]
		}
	case "rotate_match":
		angle := ss.Angle
		tol := ss.Tolerance
		if tol <= 0 {
			tol = 7
		}
		answer.Angle = &angle
		answer.Tolerance = tol
	case "dot_count":
		if ss.Count == nil {
			return demoSample{}, errors.New("dot_count missing count")
		}
		answer.Count = ss.Count
	case "block_fit":
		if ss.Choice == nil {
			return demoSample{}, errors.New("block_fit missing choice")
		}
		answer.Choice = ss.Choice
	case "slider_fit":
		if ss.Target == nil {
			return demoSample{}, errors.New("slider_fit missing target")
		}
		tol := ss.Tolerance
		if tol <= 0 {
			tol = 18
		}
		tx := pxNorm(ss.Target[0], ps.Width)
		answer.TargetX = &tx
		answer.TolerancePx = float64(tol)
	case "sequence_recall":
		if len(ss.Sequence) == 0 {
			return demoSample{}, errors.New("sequence_recall missing sequence")
		}
		answer.Sequence = append([]int(nil), ss.Sequence...)
		ds.GridRows, ds.GridCols = ps.GridRows, ps.GridCols
		ds.SequenceLength, ds.DurationMS = ps.SequenceLength, ps.DurationMS
	}
	ds.Answer = answer

	// Verify the generated sample with the provider itself before writing it.
	verifyAns, err := buildVerifyAnswer(ss, ps.Width, ps.Height)
	if err != nil {
		return demoSample{}, err
	}
	vr, err := p.Verify(ctx, providers.VerifyInput{
		Challenge: &domain.Challenge{Payload: secRaw},
		Answer:    verifyAns,
	})
	if err != nil {
		return demoSample{}, fmt.Errorf("provider verify: %w", err)
	}
	if !vr.Correct {
		return demoSample{}, fmt.Errorf("provider rejected generated answer: %s", vr.Reason)
	}

	base := strings.ReplaceAll(id, "_", "-")
	imgExt := ".png"
	if strings.HasPrefix(ps.Image, "data:image/gif;") {
		imgExt = ".gif"
	}
	imgPath, w, h, err := writeDataURI(outDir, base+imgExt, ps.Image)
	if err != nil {
		return demoSample{}, fmt.Errorf("image: %w", err)
	}
	ds.Image = "assets/demo/" + filepath.Base(imgPath)
	if w != ps.Width || h != ps.Height {
		return demoSample{}, fmt.Errorf("image is %dx%d, payload says %dx%d", w, h, ps.Width, ps.Height)
	}
	if ps.Reference != "" {
		refPath, rw, rh, err := writeDataURI(outDir, base+"-ref.png", ps.Reference)
		if err != nil {
			return demoSample{}, fmt.Errorf("reference: %w", err)
		}
		ds.Reference = "assets/demo/" + filepath.Base(refPath)
		ds.RefWidth, ds.RefHeight = rw, rh
	}
	if ps.Piece != "" {
		piecePath, pw, ph, err := writeDataURI(outDir, base+"-piece.png", ps.Piece)
		if err != nil {
			return demoSample{}, fmt.Errorf("piece: %w", err)
		}
		ds.Piece = "assets/demo/" + filepath.Base(piecePath)
		ds.PieceWidth, ds.PieceHeight = ps.PieceWidth, ps.PieceHeight
		if pw != ps.PieceWidth || ph != ps.PieceHeight {
			return demoSample{}, fmt.Errorf("piece is %dx%d, payload says %dx%d", pw, ph, ps.PieceWidth, ps.PieceHeight)
		}
	}
	for i, opt := range ps.Options {
		optPath, _, _, err := writeDataURI(outDir, fmt.Sprintf("%s-opt-%d.png", base, i), opt)
		if err != nil {
			return demoSample{}, fmt.Errorf("option %d: %w", i, err)
		}
		ds.Options = append(ds.Options, "assets/demo/"+filepath.Base(optPath))
	}
	return ds, nil
}

func pxNorm(v, size int) float64 {
	if size <= 0 {
		return 0
	}
	return float64(v) / float64(size)
}

func familyTitle(family string) string {
	switch family {
	case "hidden_clicks":
		return "Hidden clicks"
	case "path_trace":
		return "Path trace"
	case "rotate_match":
		return "Rotate match"
	case "click_order":
		return "Click order"
	case "dot_count":
		return "Dot count"
	case "block_fit":
		return "Block fit"
	case "slider_fit":
		return "Slide-to-fit"
	case "sequence_recall":
		return "Sequence recall"
	}
	return family
}

func previewLabel(family string) string {
	switch family {
	case "hidden_clicks":
		return "Fully visible eyes"
	case "path_trace":
		return "Follow the swatch color"
	case "rotate_match":
		return "Rotation slider ±7°"
	case "click_order":
		return "Ordered clicks"
	case "dot_count":
		return "Visible shape count"
	case "block_fit":
		return "Complete the 3×3"
	case "slider_fit":
		return "Slide the piece into the gap"
	case "sequence_recall":
		return "Watch the tiles, then repeat the order"
	}
	return family
}

func decodeImage(uri string) ([]byte, int, int, error) {
	const pngPrefix = "data:image/png;base64,"
	const gifPrefix = "data:image/gif;base64,"
	switch {
	case strings.HasPrefix(uri, pngPrefix):
		data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, pngPrefix))
		if err != nil {
			return nil, 0, 0, err
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return nil, 0, 0, err
		}
		return data, cfg.Width, cfg.Height, nil
	case strings.HasPrefix(uri, gifPrefix):
		data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, gifPrefix))
		if err != nil {
			return nil, 0, 0, err
		}
		cfg, err := gif.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return nil, 0, 0, err
		}
		return data, cfg.Width, cfg.Height, nil
	default:
		return nil, 0, 0, errors.New("not a PNG or GIF data URI")
	}
}

func writeDataURI(outDir, name, uri string) (string, int, int, error) {
	data, w, h, err := decodeImage(uri)
	if err != nil {
		return "", 0, 0, fmt.Errorf("%s: %w", name, err)
	}
	path := filepath.Join(outDir, name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return "", 0, 0, err
	}
	return path, w, h, nil
}

func buildVerifyAnswer(ss secretStep, width, height int) (json.RawMessage, error) {
	step := map[string]any{}
	switch ss.Family {
	case "hidden_clicks", "click_order":
		pts := make([][2]float64, 0, len(ss.Targets))
		for _, t := range ss.Targets {
			pts = append(pts, [2]float64{pxNorm(t[0], width), pxNorm(t[1], height)})
		}
		step["points"] = pts
	case "path_trace":
		if ss.Target == nil {
			return nil, errors.New("path_trace missing target")
		}
		step["points"] = [][2]float64{{pxNorm(ss.Target[0], width), pxNorm(ss.Target[1], height)}}
	case "rotate_match":
		step["angle"] = ss.Angle
	case "dot_count":
		step["count"] = *ss.Count
	case "block_fit":
		step["choice"] = *ss.Choice
	case "slider_fit":
		step["x"] = pxNorm(ss.Target[0], width)
	case "sequence_recall":
		step["sequence"] = ss.Sequence
	default:
		return nil, fmt.Errorf("unknown family %q", ss.Family)
	}
	return json.Marshal(map[string]any{"steps": []any{step}})
}
