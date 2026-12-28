package cognitive

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/gif"
	"math"
)

const (
	sequenceRecallWidth  = 420
	sequenceRecallHeight = 300
	sequenceRecallRows   = 3
	sequenceRecallCols   = 3
)

var sequenceAccentColors = []color.RGBA{
	rgb(0xFF, 0xC1, 0x3D), // amber
	rgb(0x35, 0xD6, 0xFF), // cyan
	rgb(0xFF, 0x5C, 0x8A), // coral
	rgb(0x8C, 0xF0, 0x4B), // lime
	rgb(0xA8, 0x7B, 0xFF), // violet
	rgb(0xFF, 0x8A, 0x3D), // orange
	rgb(0x3D, 0xE0, 0xB0), // mint
	rgb(0xF2, 0xE8, 0x5C), // yellow
}

var sequenceTileBases = []color.RGBA{
	rgb(0x2B, 0x33, 0x3F), // slate
	rgb(0x27, 0x3B, 0x3D), // deep teal
	rgb(0x30, 0x33, 0x4E), // indigo
	rgb(0x37, 0x33, 0x3C), // plum charcoal
	rgb(0x2C, 0x3B, 0x30), // forest
	rgb(0x3A, 0x3C, 0x48), // steel
}

type sequenceTileRect struct {
	x0, y0, x1, y1 float64
}

type sequenceStyle struct {
	tiles      [9]sequenceTileRect
	radius     float64
	accent     color.RGBA
	tileBase   color.RGBA
	faceCols   [9]color.RGBA
	border     color.RGBA
	bevel      color.RGBA
	marker     color.RGBA
	markerDark color.RGBA
	markerPos  int
	bright     color.RGBA
	glow       color.RGBA
	deep       color.RGBA
	pal        color.Palette
}

// generateSequenceRecall builds a 3x3 temporal sequence-memory puzzle and an
// animated GIF that plays the highlight order once. Chain step 1 uses a
// slightly longer sequence.
func generateSequenceRecall(stepIndex, chain int) (publicStep, secretStep, error) {
	minLen, maxLen := 3, 4
	if stepIndex > 0 && chain >= 2 {
		minLen, maxLen = 4, 5
	}
	nRange, err := randIntn(maxLen - minLen + 1)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	n := minLen + nRange

	cells := make([]int, sequenceRecallRows*sequenceRecallCols)
	for i := range cells {
		cells[i] = i
	}
	if err := shuffleSlice(len(cells), func(i, j int) { cells[i], cells[j] = cells[j], cells[i] }); err != nil {
		return publicStep{}, secretStep{}, err
	}
	seq := append([]int(nil), cells[:n]...)

	accentIdx, err := randIntn(len(sequenceAccentColors))
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	baseIdx, err := randIntn(len(sequenceTileBases))
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	st, err := randomSequenceStyle(
		sequenceAccentColors[accentIdx],
		sequenceTileBases[baseIdx],
	)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}

	c := newCanvas(sequenceRecallWidth, sequenceRecallHeight, rgb(0xF4, 0xF1, 0xE8))
	if err := drawCamoBackground(c, true); err != nil {
		return publicStep{}, secretStep{}, err
	}
	for i := range st.tiles {
		drawSequenceTile(c, st, i)
	}

	baseRGBA := downsample(c.hi, c.w, c.h)
	cache := make(map[uint32]uint8)
	idle := quantizeSequenceFrame(baseRGBA, nil, st.pal, cache)
	prev := baseRGBA
	frames := []*image.Paletted{idle}
	delays := make([]int, 0, 2*n+1)

	initialDelay, err := randIntn(21)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	delays = append(delays, 60+initialDelay)

	for k, cell := range seq {
		highlightDelay, err := randIntn(16)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		hc := cloneSequenceCanvas(c)
		drawSequenceHighlight(hc, st, cell)
		hiRGBA := downsample(hc.hi, hc.w, hc.h)
		frames = append(frames, quantizeSequenceFrame(hiRGBA, prev, st.pal, cache))
		prev = hiRGBA
		delays = append(delays, 50+highlightDelay)
		if k < len(seq)-1 {
			gapDelay, err := randIntn(11)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			frames = append(frames, quantizeSequenceFrame(baseRGBA, prev, st.pal, cache))
			prev = baseRGBA
			delays = append(delays, 15+gapDelay)
		}
	}
	finalDelay, err := randIntn(16)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	frames = append(frames, quantizeSequenceFrame(baseRGBA, prev, st.pal, cache))
	delays = append(delays, 40+finalDelay)

	img, err := encodeSequenceGIF(frames, delays, st.pal)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}

	totalCs := 0
	for _, d := range delays {
		totalCs += d
	}
	durationMS := totalCs * 10

	pub := publicStep{
		Family:         familySequenceRecall,
		Kind:           "sequence",
		Prompt:         fmt.Sprintf("Watch %d tiles light up in order, then click them in the same order.", n),
		Image:          img,
		Width:          sequenceRecallWidth,
		Height:         sequenceRecallHeight,
		GridRows:       sequenceRecallRows,
		GridCols:       sequenceRecallCols,
		SequenceLength: n,
		DurationMS:     durationMS,
	}
	sec := secretStep{
		Family:   familySequenceRecall,
		Sequence: seq,
		GridRows: sequenceRecallRows,
		GridCols: sequenceRecallCols,
	}
	return pub, sec, nil
}

func randomSequenceStyle(accent, tileBase color.RGBA) (sequenceStyle, error) {
	var st sequenceStyle
	size, err := randFloat(72, 80)
	if err != nil {
		return st, err
	}
	gap, err := randFloat(10, 15)
	if err != nil {
		return st, err
	}
	radius, err := randFloat(8, 14)
	if err != nil {
		return st, err
	}
	markerPos, err := randIntn(4)
	if err != nil {
		return st, err
	}

	st.radius = radius
	st.accent = accent
	st.tileBase = tileBase
	st.markerPos = markerPos
	st.border = shade(tileBase, 0.62)
	st.bevel = shade(tileBase, 1.12)
	faceShades := []float64{0.92, 1.0, 1.08}
	for i := range st.faceCols {
		idx, err := randIntn(len(faceShades))
		if err != nil {
			return st, err
		}
		st.faceCols[i] = shade(tileBase, faceShades[idx])
	}
	st.marker = mixRGBA(tileBase, rgb(0xEE, 0xF0, 0xF2), 0.62)
	st.markerDark = shade(accent, 0.48)
	st.bright = mixRGBA(accent, rgb(0xFF, 0xFF, 0xFF), 0.42)
	st.glow = shade(accent, 0.72)
	st.deep = shade(accent, 0.48)

	total := 3*size + 2*gap
	ox := (sequenceRecallWidth - total) / 2
	oy := (sequenceRecallHeight - total) / 2
	for r := 0; r < sequenceRecallRows; r++ {
		for col := 0; col < sequenceRecallCols; col++ {
			x0 := ox + float64(col)*(size+gap)
			y0 := oy + float64(r)*(size+gap)
			st.tiles[r*sequenceRecallCols+col] = sequenceTileRect{
				x0: x0, y0: y0, x1: x0 + size, y1: y0 + size,
			}
		}
	}

	st.pal = sequencePalette(st)
	return st, nil
}

// sequencePalette keeps the colour table compact (well under 64 entries) so
// every GIF frame shares one global table and compresses to a small payload.
func sequencePalette(st sequenceStyle) color.Palette {
	// Index 0 is transparent so delta frames only carry the changed tile.
	pal := make(color.Palette, 0, 64)
	pal = append(pal, color.RGBA{})
	seen := make(map[color.RGBA]bool, 64)
	add := func(c color.RGBA) {
		if seen[c] {
			return
		}
		seen[c] = true
		pal = append(pal, c)
	}
	for _, base := range lightBgTints {
		for _, f := range []float64{0.72, 0.84, 0.94, 1.0} {
			add(shade(base, f))
		}
	}
	for _, f := range []float64{0.62, 0.92, 1.0, 1.08, 1.12} {
		add(shade(st.tileBase, f))
	}
	add(st.accent)
	add(st.bright)
	add(st.glow)
	add(st.deep)
	add(st.marker)
	add(rgb(0xF5, 0xF5, 0xF2))
	add(rgb(0xD8, 0xDD, 0xE4))
	add(rgb(0x9A, 0xA0, 0xAA))
	return pal
}

func roundedRectPoly(x0, y0, x1, y1, r float64) [][2]float64 {
	maxR := math.Min(x1-x0, y1-y0) / 2
	if r > maxR {
		r = maxR
	}
	if r < 0 {
		r = 0
	}
	if r == 0 {
		return [][2]float64{{x0, y0}, {x1, y0}, {x1, y1}, {x0, y1}}
	}
	pts := make([][2]float64, 0, 20)
	const seg = 5
	arc := func(cx, cy, start float64) {
		for i := 0; i <= seg; i++ {
			a := start + (math.Pi/2)*float64(i)/seg
			pts = append(pts, [2]float64{cx + r*math.Cos(a), cy + r*math.Sin(a)})
		}
	}
	arc(x0+r, y0+r, math.Pi)     // top-left
	arc(x1-r, y0+r, 1.5*math.Pi) // top-right
	arc(x1-r, y1-r, 0)           // bottom-right
	arc(x0+r, y1-r, 0.5*math.Pi) // bottom-left
	return pts
}

func drawRoundedRect(c *canvas, x0, y0, x1, y1, r float64, col color.RGBA) {
	c.polygon(roundedRectPoly(x0, y0, x1, y1, r), col)
}

func drawSequenceTile(c *canvas, st sequenceStyle, idx int) {
	t := st.tiles[idx]
	drawRoundedRect(c, t.x0-2, t.y0-2, t.x1+2, t.y1+2, st.radius+2, st.border)
	drawRoundedRect(c, t.x0, t.y0, t.x1, t.y1, st.radius, st.faceCols[idx])
	// Subtle top bevel and inset edge for a styled tile face.
	drawRoundedRect(c, t.x0+6, t.y0+6, t.x1-6, t.y1-6, math.Max(1, st.radius-4), st.bevel)
	drawRoundedRect(c, t.x0+8, t.y0+8, t.x1-8, t.y1-8, math.Max(1, st.radius-5), st.faceCols[idx])
	drawSequenceMarkers(c, st, t, st.marker)
}

func drawSequenceHighlight(c *canvas, st sequenceStyle, idx int) {
	t := st.tiles[idx]
	drawRoundedRect(c, t.x0-7, t.y0-7, t.x1+7, t.y1+7, st.radius+6, st.deep)
	drawRoundedRect(c, t.x0-3.5, t.y0-3.5, t.x1+3.5, t.y1+3.5, st.radius+3.5, st.glow)
	drawRoundedRect(c, t.x0, t.y0, t.x1, t.y1, st.radius, st.deep)
	drawRoundedRect(c, t.x0+2.2, t.y0+2.2, t.x1-2.2, t.y1-2.2, math.Max(1, st.radius-2), st.accent)
	drawRoundedRect(c, t.x0+6.5, t.y0+6.5, t.x1-6.5, t.y1-6.5, math.Max(1, st.radius-4), st.bright)
	drawSequenceMarkers(c, st, t, st.markerDark)
}

func drawSequenceMarkers(c *canvas, st sequenceStyle, t sequenceTileRect, col color.RGBA) {
	const inset, spacing = 11.0, 6.4
	var bx, by, dx float64
	switch st.markerPos {
	case 0:
		bx, by, dx = t.x0+inset, t.y0+inset, spacing
	case 1:
		bx, by, dx = t.x1-inset, t.y0+inset, -spacing
	case 2:
		bx, by, dx = t.x0+inset, t.y1-inset, spacing
	default:
		bx, by, dx = t.x1-inset, t.y1-inset, -spacing
	}
	for i := 0; i < 3; i++ {
		c.ellipse(bx+dx*float64(i), by, 2.3, 2.3, col)
	}
}

func cloneSequenceCanvas(c *canvas) *canvas {
	hi := image.NewRGBA(c.hi.Bounds())
	draw.Draw(hi, hi.Bounds(), c.hi, image.Point{}, draw.Src)
	return &canvas{w: c.w, h: c.h, hi: hi}
}

func quantizeSequenceFrame(src, prev *image.RGBA, pal color.Palette, cache map[uint32]uint8) *image.Paletted {
	pr := make([]int, len(pal))
	pg := make([]int, len(pal))
	pb := make([]int, len(pal))
	for i := 1; i < len(pal); i++ {
		rgba := pal[i].(color.RGBA)
		pr[i], pg[i], pb[i] = int(rgba.R), int(rgba.G), int(rgba.B)
	}
	dst := image.NewPaletted(src.Bounds(), pal)
	b := src.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			o := src.PixOffset(x, y)
			r, g, bl := src.Pix[o], src.Pix[o+1], src.Pix[o+2]
			if prev != nil {
				po := prev.PixOffset(x, y)
				if prev.Pix[po] == r && prev.Pix[po+1] == g && prev.Pix[po+2] == bl {
					continue // transparent: keep the prior composited pixel
				}
			}
			key := uint32(r)<<16 | uint32(g)<<8 | uint32(bl)
			idx, ok := cache[key]
			if !ok {
				best, bestD := 1, math.MaxInt
				for i := 1; i < len(pal); i++ {
					dr := int(r) - pr[i]
					dg := int(g) - pg[i]
					db := int(bl) - pb[i]
					d := dr*dr + dg*dg + db*db
					if d < bestD {
						bestD = d
						best = i
						if d == 0 {
							break
						}
					}
				}
				idx = uint8(best)
				cache[key] = idx
			}
			dst.Pix[dst.PixOffset(x, y)] = idx
		}
	}
	return dst
}

func encodeSequenceGIF(frames []*image.Paletted, delays []int, pal color.Palette) (string, error) {
	if len(frames) < 2 || len(frames) != len(delays) {
		return "", errors.New("sequence_recall: invalid GIF frame configuration")
	}
	var buf bytes.Buffer
	g := &gif.GIF{
		Image:     frames,
		Delay:     delays,
		LoopCount: -1, // play once, no Netscape loop extension
		Config: image.Config{
			ColorModel: pal,
			Width:      sequenceRecallWidth,
			Height:     sequenceRecallHeight,
		},
	}
	if err := gif.EncodeAll(&buf, g); err != nil {
		return "", err
	}
	return "data:image/gif;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}
