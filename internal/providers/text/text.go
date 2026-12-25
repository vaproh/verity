// Package text implements the server-rendered text CAPTCHA provider.
package text

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	mrand "math/rand/v2"
	"strings"
	"sync"

	"golang.org/x/image/draw"
	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/gomono"
	"golang.org/x/image/font/gofont/gomonobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/f64"
	"golang.org/x/image/math/fixed"

	"github.com/vaproh/verity/internal/domain"
	"github.com/vaproh/verity/internal/providers"
)

const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ2345679"

// Provider implements providers.Provider for text challenges.
type Provider struct{}

var _ providers.Provider = (*Provider)(nil)

// New returns a new text provider.
func New() *Provider { return &Provider{} }

// Type returns the provider identifier.
func (*Provider) Type() string { return domain.ProviderText }

type publicPayload struct {
	Image  string `json:"image"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
	Prompt string `json:"prompt"`
}

type secretPayload struct {
	Code string `json:"code"`
}

var (
	fontsOnce sync.Once
	fonts     map[string]*opentype.Font
	fontsErr  error
)

func loadFonts() (map[string]*opentype.Font, error) {
	fontsOnce.Do(func() {
		data := map[string][]byte{
			"sans":      goregular.TTF,
			"bold":      gobold.TTF,
			"mono":      gomono.TTF,
			"mono-bold": gomonobold.TTF,
		}
		fonts = make(map[string]*opentype.Font, len(data))
		for name, ttf := range data {
			f, err := opentype.Parse(ttf)
			if err != nil {
				fontsErr = fmt.Errorf("text: parse font %q: %w", name, err)
				return
			}
			fonts[name] = f
		}
	})
	return fonts, fontsErr
}

// Create generates a random code and renders it as an obfuscated PNG.
func (*Provider) Create(ctx context.Context, in providers.CreateInput) (*providers.CreateResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cfg := in.Config.Text
	fontName := mapFontName(cfg.Font)
	loaded, err := loadFonts()
	if err != nil {
		return nil, err
	}
	fontTTF, ok := loaded[fontName]
	if !ok {
		fontTTF = loaded["sans"]
	}

	length := cfg.Length
	if length < 4 {
		length = 4
	}
	if length > 8 {
		length = 8
	}
	if in.Strength == providers.StrengthStrong && length < 8 {
		length++
	}
	code, err := randomCode(length)
	if err != nil {
		return nil, fmt.Errorf("text: random code: %w", err)
	}

	width := 36*length + 56
	height := 84

	bgMode := cfg.Background
	if bgMode != "light" && bgMode != "dark" && bgMode != "random" {
		bgMode = "light"
	}
	if bgMode == "random" {
		if mrand.IntN(2) == 0 {
			bgMode = "light"
		} else {
			bgMode = "dark"
		}
	}

	img := render(code, fontTTF, width, height, bgMode)

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("text: encode png: %w", err)
	}
	pub := publicPayload{
		Image:  "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()),
		Width:  width,
		Height: height,
		Prompt: "Enter the characters shown",
	}
	maxAttempts := cfg.MaxAttempts
	if maxAttempts < 1 {
		maxAttempts = 3
	}
	return &providers.CreateResult{
		Public:      pub,
		Secret:      secretPayload{Code: code},
		MaxAttempts: maxAttempts,
	}, nil
}

// Verify checks the submitted code case-insensitively in constant time.
func (*Provider) Verify(ctx context.Context, in providers.VerifyInput) (providers.VerifyResult, error) {
	if err := ctx.Err(); err != nil {
		return providers.VerifyResult{}, err
	}
	if in.Challenge == nil {
		return providers.VerifyResult{}, errors.New("text: missing challenge")
	}
	var sec secretPayload
	if err := json.Unmarshal(in.Challenge.Payload, &sec); err != nil {
		return providers.VerifyResult{}, fmt.Errorf("text: decode secret: %w", err)
	}
	if sec.Code == "" {
		return providers.VerifyResult{}, errors.New("text: invalid secret payload")
	}
	raw := bytes.TrimSpace(in.Answer)
	if len(raw) == 0 || raw[0] != '"' {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	var answer string
	if err := json.Unmarshal(raw, &answer); err != nil {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	answer = strings.ToUpper(strings.TrimSpace(answer))
	if len(answer) == 0 || len(answer) > 16 {
		return providers.VerifyResult{Correct: false, Reason: "malformed"}, nil
	}
	want := strings.ToUpper(sec.Code)
	if subtle.ConstantTimeCompare([]byte(answer), []byte(want)) != 1 {
		return providers.VerifyResult{Correct: false, Reason: "incorrect"}, nil
	}
	return providers.VerifyResult{Correct: true, Reason: "ok"}, nil
}

func mapFontName(name string) string {
	switch name {
	case "bold":
		return "bold"
	case "mono":
		return "mono"
	case "mono-bold":
		return "mono-bold"
	case "sans", "serif", "":
		return "sans"
	default:
		return "sans"
	}
}

func randomCode(length int) (string, error) {
	out := make([]byte, length)
	buf := make([]byte, 32)
	for i := 0; i < length; {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if i >= length {
				break
			}
			// Rejection sampling keeps the distribution uniform.
			if int(b) >= 256-(256%len(alphabet)) {
				continue
			}
			out[i] = alphabet[int(b)%len(alphabet)]
			i++
		}
	}
	return string(out), nil
}

func render(code string, f *opentype.Font, width, height int, bgMode string) *image.RGBA {
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	var bg, inkBase color.RGBA
	if bgMode == "dark" {
		bg = hsv(float64(mrand.IntN(40)+210), 0.30+mrand.Float64()*0.25, 0.12+mrand.Float64()*0.10)
		inkBase = color.RGBA{
			R: uint8(225 + mrand.IntN(25)),
			G: uint8(225 + mrand.IntN(25)),
			B: uint8(225 + mrand.IntN(25)),
			A: 255,
		}
	} else {
		bg = hsv(mrand.Float64()*360, 0.12+mrand.Float64()*0.22, 0.86+mrand.Float64()*0.12)
		inkBase = color.RGBA{
			R: uint8(15 + mrand.IntN(50)),
			G: uint8(15 + mrand.IntN(50)),
			B: uint8(15 + mrand.IntN(50)),
			A: 255,
		}
	}
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.SetRGBA(x, y, bg)
		}
	}

	const (
		tmpW     = 64
		tmpH     = 84
		fontSz   = 40.0
		srcCX    = 32.0
		srcCY    = 42.0
		baseline = 42.0
	)
	cellW := 36.0
	startX := (float64(width) - cellW*float64(len(code))) / 2

	for i := 0; i < len(code); i++ {
		ch := string(code[i])
		face, err := opentype.NewFace(f, &opentype.FaceOptions{Size: fontSz, DPI: 72, Hinting: font.HintingFull})
		if err != nil {
			continue
		}
		metrics := face.Metrics()
		glyphW := font.MeasureString(face, ch)

		tmp := image.NewRGBA(image.Rect(0, 0, tmpW, tmpH))
		ink := jitterColor(inkBase, 22)
		drawer := font.Drawer{
			Dst:  tmp,
			Src:  image.NewUniform(ink),
			Face: face,
			Dot: fixed.Point26_6{
				X: fixed.Int26_6(32<<6) - glyphW/2,
				Y: fixed.I(int(baseline + float64(metrics.CapHeight.Ceil())/2)),
			},
		}
		drawer.DrawString(ch)
		face.Close()

		angle := (mrand.Float64()*24 - 12) * math.Pi / 180
		cosA, sinA := math.Cos(angle), math.Sin(angle)
		cx := startX + cellW*(float64(i)+0.5) + (mrand.Float64()*8 - 4)
		cy := 42.0 + (mrand.Float64()*8 - 4)
		m := f64.Aff3{
			cosA, -sinA, cx - cosA*srcCX + sinA*srcCY,
			sinA, cosA, cy - sinA*srcCX - cosA*srcCY,
		}
		draw.BiLinear.Transform(img, m, tmp, tmp.Bounds(), draw.Over, nil)
	}

	// Wavy baseline accent.
	waveY := 42.0 + float64(mrand.IntN(21)-10)
	waveAmp := 2.0 + mrand.Float64()*2.0
	wavePhase := mrand.Float64() * math.Pi * 2
	waveColor := inkBase
	waveColor.A = uint8(45 + mrand.IntN(30))
	for x := 0; x < width; x++ {
		y := waveY + waveAmp*math.Sin(float64(x)/22.0+wavePhase)
		blendPixel(img, x, int(math.Round(y)), waveColor)
	}

	// Crossing lines.
	lines := 1 + mrand.IntN(2)
	for l := 0; l < lines; l++ {
		x0 := float64(mrand.IntN(width))
		y0 := float64(mrand.IntN(height))
		x1 := float64(mrand.IntN(width))
		y1 := float64(mrand.IntN(height))
		lc := jitterColor(inkBase, 10)
		lc.A = uint8(50 + mrand.IntN(45))
		drawLine(img, x0, y0, x1, y1, lc)
	}

	// Noise dots.
	dots := 30 + mrand.IntN(21)
	for d := 0; d < dots; d++ {
		x := mrand.IntN(width)
		y := mrand.IntN(height)
		nc := jitterColor(inkBase, 30)
		nc.A = uint8(60 + mrand.IntN(80))
		blendPixel(img, x, y, nc)
		if mrand.IntN(3) == 0 {
			blendPixel(img, x+1, y, nc)
			blendPixel(img, x, y+1, nc)
		}
	}
	return img
}

func jitterColor(c color.RGBA, amount int) color.RGBA {
	j := func(v uint8) uint8 {
		n := int(v) + mrand.IntN(amount*2+1) - amount
		if n < 0 {
			n = 0
		}
		if n > 255 {
			n = 255
		}
		return uint8(n)
	}
	return color.RGBA{R: j(c.R), G: j(c.G), B: j(c.B), A: 255}
}

func hsv(h, s, v float64) color.RGBA {
	c := v * s
	hf := math.Mod(h, 360) / 60
	x := c * (1 - math.Abs(math.Mod(hf, 2)-1))
	var r, g, b float64
	switch {
	case hf < 1:
		r, g, b = c, x, 0
	case hf < 2:
		r, g, b = x, c, 0
	case hf < 3:
		r, g, b = 0, c, x
	case hf < 4:
		r, g, b = 0, x, c
	case hf < 5:
		r, g, b = x, 0, c
	default:
		r, g, b = c, 0, x
	}
	m := v - c
	return color.RGBA{
		R: uint8(math.Round((r + m) * 255)),
		G: uint8(math.Round((g + m) * 255)),
		B: uint8(math.Round((b + m) * 255)),
		A: 255,
	}
}

// blendPixel composites src over the existing pixel at (x, y).
func blendPixel(img *image.RGBA, x, y int, src color.RGBA) {
	if x < 0 || y < 0 || x >= img.Rect.Dx() || y >= img.Rect.Dy() {
		return
	}
	i := img.PixOffset(x, y)
	sa := float64(src.A) / 255
	da := float64(img.Pix[i+3]) / 255
	outA := sa + da*(1-sa)
	if outA == 0 {
		return
	}
	for k := 0; k < 3; k++ {
		sc := float64([]uint8{src.R, src.G, src.B}[k])
		dc := float64(img.Pix[i+k])
		img.Pix[i+k] = uint8(math.Round((sc*sa + dc*da*(1-sa)) / outA))
	}
	img.Pix[i+3] = uint8(math.Round(outA * 255))
}

func drawLine(img *image.RGBA, x0, y0, x1, y1 float64, c color.RGBA) {
	dx, dy := x1-x0, y1-y0
	steps := int(math.Max(math.Abs(dx), math.Abs(dy)))
	if steps < 1 {
		steps = 1
	}
	for i := 0; i <= steps; i++ {
		t := float64(i) / float64(steps)
		x := int(math.Round(x0 + dx*t))
		y := int(math.Round(y0 + dy*t))
		blendPixel(img, x, y, c)
		// Slightly thicken so thin lines survive scaling.
		blendPixel(img, x+1, y, color.RGBA{R: c.R, G: c.G, B: c.B, A: c.A / 2})
	}
}
