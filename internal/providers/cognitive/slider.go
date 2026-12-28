package cognitive

import (
	"errors"
	"image/color"
	"math"
)

const (
	sliderFitWidth     = 420
	sliderFitHeight    = 300
	sliderFitTargetY   = 150
	sliderFitTolerance = 18
)

var sliderFitPrompts = []string{
	"Slide the puzzle piece into the matching gap.",
	"Drag the slider to fit the puzzle piece.",
}

var sliderPieceColors = []color.RGBA{
	rgb(0xFF, 0x6B, 0x35),
	rgb(0x2E, 0xC4, 0xB6),
	rgb(0xF4, 0x4E, 0x8A),
	rgb(0x8A, 0x5C, 0xF5),
	rgb(0xE8, 0xC5, 0x1E),
	rgb(0x35, 0x9B, 0xF0),
	rgb(0x6B, 0xC8, 0x4A),
}

type puzzleShapeKind int

const (
	puzzleKnob puzzleShapeKind = iota
	puzzleL
	puzzleArrow
	puzzleStar
	puzzleCross
	puzzleT
)

var puzzleShapes = []puzzleShapeKind{
	puzzleKnob, puzzleL, puzzleArrow, puzzleStar, puzzleCross, puzzleT,
}

// puzzleShapePolys returns the silhouette as a union of convex polygons in
// local coordinates centred on the origin.
func puzzleShapePolys(kind puzzleShapeKind) [][][2]float64 {
	switch kind {
	case puzzleKnob:
		// Square body with a knob on the right and one on top.
		return [][][2]float64{
			{{-26, -26}, {26, -26}, {26, 26}, {-26, 26}},
			regularPolygon(34, 0, 13, 13, 16, 0),
			regularPolygon(0, -34, 12, 12, 16, 0.2),
		}
	case puzzleL:
		return [][][2]float64{
			{{-30, -30}, {4, -30}, {4, 2}, {30, 2}, {30, 30}, {-30, 30}},
		}
	case puzzleArrow:
		return [][][2]float64{
			{{-34, -9}, {8, -9}, {8, 9}, {-34, 9}},
			{{8, -24}, {38, 0}, {8, 24}},
		}
	case puzzleCross:
		return [][][2]float64{{
			{-12, -38}, {12, -38}, {12, -12}, {38, -12}, {38, 12}, {12, 12},
			{12, 38}, {-12, 38}, {-12, 12}, {-38, 12}, {-38, -12}, {-12, -12},
		}}
	case puzzleT:
		return [][][2]float64{{
			{-34, -32}, {34, -32}, {34, -16}, {12, -16},
			{12, 38}, {-12, 38}, {-12, -16}, {-34, -16},
		}}
	case puzzleStar:
		pts := make([][2]float64, 10)
		for i := 0; i < 10; i++ {
			r := 40.0
			if i%2 == 1 {
				r = 18.0
			}
			a := -math.Pi/2 + 2*math.Pi*float64(i)/10
			pts[i] = [2]float64{r * math.Cos(a), r * math.Sin(a)}
		}
		return [][][2]float64{pts}
	}
	return nil
}

func transformPolys(polys [][][2]float64, cx, cy, scale, rot float64) [][][2]float64 {
	c, s := math.Cos(rot), math.Sin(rot)
	out := make([][][2]float64, len(polys))
	for i, poly := range polys {
		out[i] = make([][2]float64, len(poly))
		for j, p := range poly {
			x, y := p[0]*scale, p[1]*scale
			out[i][j] = [2]float64{cx + x*c - y*s, cy + x*s + y*c}
		}
	}
	return out
}

func polysBounds(polys [][][2]float64) (float64, float64, float64, float64) {
	minX, minY := math.Inf(1), math.Inf(1)
	maxX, maxY := math.Inf(-1), math.Inf(-1)
	for _, poly := range polys {
		for _, p := range poly {
			if p[0] < minX {
				minX = p[0]
			}
			if p[0] > maxX {
				maxX = p[0]
			}
			if p[1] < minY {
				minY = p[1]
			}
			if p[1] > maxY {
				maxY = p[1]
			}
		}
	}
	return minX, minY, maxX, maxY
}

func polysMaxRadius(polys [][][2]float64) float64 {
	maxR := 0.0
	for _, poly := range polys {
		for _, p := range poly {
			if r := math.Hypot(p[0], p[1]); r > maxR {
				maxR = r
			}
		}
	}
	return maxR
}

func pointInPolys(polys [][][2]float64, x, y float64) bool {
	for _, poly := range polys {
		if pointInPolygon(x, y, poly) {
			return true
		}
	}
	return false
}

// paintSilhouette rasterizes the union of polys at supersampled resolution,
// painting a fill and an inward border of bwHi hi-res pixels.
func paintSilhouette(c *canvas, polys [][][2]float64, bwHi int, fill func(px, py int) color.RGBA, border color.RGBA) {
	paintSilhouetteStyled(c, polys, bwHi, fill, func(px, py int, _ color.RGBA) (color.RGBA, bool) {
		return border, true
	})
}

// paintSilhouetteStyled is paintSilhouette with a per-pixel edge decision so
// slider gaps can use broken, muted outlines that mix into the background.
func paintSilhouetteStyled(c *canvas, polys [][][2]float64, bwHi int, fill func(px, py int) color.RGBA, edgeColor func(px, py int, fillCol color.RGBA) (color.RGBA, bool)) {
	minX, minY, maxX, maxY := polysBounds(polys)
	s := float64(supersample)
	maxPX := c.w*supersample - 1
	maxPY := c.h*supersample - 1
	x0 := int(math.Floor(minX*s)) - 1
	y0 := int(math.Floor(minY*s)) - 1
	x1 := int(math.Ceil(maxX*s)) + 1
	y1 := int(math.Ceil(maxY*s)) + 1
	if x0 < 0 {
		x0 = 0
	}
	if y0 < 0 {
		y0 = 0
	}
	if x1 > maxPX {
		x1 = maxPX
	}
	if y1 > maxPY {
		y1 = maxPY
	}
	if x1 < x0 || y1 < y0 {
		return
	}
	mw, mh := x1-x0+1, y1-y0+1
	mask := make([]bool, mw*mh)
	for py := y0; py <= y1; py++ {
		y := (float64(py) + 0.5) / s
		row := (py - y0) * mw
		for px := x0; px <= x1; px++ {
			x := (float64(px) + 0.5) / s
			if pointInPolys(polys, x, y) {
				mask[row+px-x0] = true
			}
		}
	}
	inside := func(px, py int) bool {
		if px < x0 || px > x1 || py < y0 || py > y1 {
			return false
		}
		return mask[(py-y0)*mw+px-x0]
	}
	for py := y0; py <= y1; py++ {
		for px := x0; px <= x1; px++ {
			if !inside(px, py) {
				continue
			}
			edge := false
			for d := 1; d <= bwHi; d++ {
				if !inside(px+d, py) || !inside(px-d, py) || !inside(px, py+d) || !inside(px, py-d) {
					edge = true
					break
				}
			}
			col := fill(px, py)
			if edge {
				if ec, ok := edgeColor(px, py, col); ok {
					col = ec
				}
			}
			c.setHi(px, py, col)
		}
	}
}

func camoHash(x, y, seed int) uint32 {
	h := uint32(x)*374761393 + uint32(y)*668265263 + uint32(seed)*2246822519
	h = (h ^ (h >> 13)) * 1274126177
	h ^= h >> 16
	return h
}

type sliderGapStyle struct {
	dark, texture, edge color.RGBA
	pattern             int
	period              int
	seed                int
	dashLen             int
	phase               int
	density             int
	edgeWidth           int
}

func randomGapStyle(tint color.RGBA) (sliderGapStyle, error) {
	var st sliderGapStyle
	darkFactor, err := randFloat(0.34, 0.48)
	if err != nil {
		return st, err
	}
	st.dark, err = jitterColor(shade(tint, darkFactor), 4)
	if err != nil {
		return st, err
	}
	texFactor, err := randFloat(darkFactor+0.10, darkFactor+0.26)
	if err != nil {
		return st, err
	}
	st.texture, err = jitterColor(shade(tint, texFactor), 5)
	if err != nil {
		return st, err
	}
	edgeFactor, err := randFloat(1.55, 1.95)
	if err != nil {
		return st, err
	}
	st.edge, err = jitterColor(shade(tint, edgeFactor), 7)
	if err != nil {
		return st, err
	}
	st.pattern, err = randIntn(4)
	if err != nil {
		return st, err
	}
	periodRange, err := randIntn(6)
	if err != nil {
		return st, err
	}
	st.period = 4 + periodRange // logical px
	st.seed, err = randIntn(1 << 20)
	if err != nil {
		return st, err
	}
	dashRange, err := randIntn(5)
	if err != nil {
		return st, err
	}
	st.dashLen = 4 + dashRange
	st.phase, err = randIntn(2)
	if err != nil {
		return st, err
	}
	densityRange, err := randIntn(35)
	if err != nil {
		return st, err
	}
	st.density = 45 + densityRange
	widthRange, err := randIntn(2)
	if err != nil {
		return st, err
	}
	st.edgeWidth = 2 + widthRange // 1..1.5 logical px
	return st, nil
}

func gapFillColor(st sliderGapStyle, px, py int) color.RGBA {
	lx, ly := px/2, py/2
	switch st.pattern {
	case 0:
		if ((lx+ly)/st.period+st.phase)%2 == 0 {
			return st.texture
		}
	case 1:
		if ((lx/st.period)+st.phase)%2 == 0 {
			return st.texture
		}
	case 2:
		if ((lx/st.period)+(ly/st.period)+st.phase)%2 == 0 {
			return st.texture
		}
	default:
		if camoHash(lx/3, ly/3, st.seed)%5 == 0 {
			return st.texture
		}
	}
	return st.dark
}

func gapEdgeColor(st sliderGapStyle, px, py int, fillCol color.RGBA) (color.RGBA, bool) {
	lx, ly := px/2, py/2
	if int(camoHash(lx, ly, st.seed)%100) >= st.density {
		return fillCol, false
	}
	dashA := ((lx+ly)/st.dashLen+st.phase)&1 == 0
	dashB := (((lx-ly)/st.dashLen+st.phase)%2+2)%2 == 0
	if !(dashA || dashB) {
		return fillCol, false
	}
	// Break up the border into noisy chunks rather than a uniform outline.
	if int(camoHash(lx/2, ly/2, st.seed+17)%100) < 25 {
		return st.texture, true
	}
	return st.edge, true
}

type sliderGap struct {
	kind  puzzleShapeKind
	cx    float64
	cy    float64
	scale float64
	rot   float64
	r     float64
}

func gapRadius(kind puzzleShapeKind, scale float64) float64 {
	return scale * polysMaxRadius(puzzleShapePolys(kind))
}

func generateSliderFit() (publicStep, secretStep, error) {
	pieceExtra, err := randIntn(5)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	pieceSize := 112 + 2*pieceExtra // 112..120 padded square piece
	pieceW, pieceH := pieceSize, pieceSize

	lowX := pieceW/2 + 8
	if lowX < int(math.Ceil(0.45*sliderFitWidth)) {
		lowX = int(math.Ceil(0.45 * sliderFitWidth))
	}
	highX := sliderFitWidth - pieceW/2 - 8
	if highX > int(math.Floor(0.85*sliderFitWidth)) {
		highX = int(math.Floor(0.85 * sliderFitWidth))
	}
	if lowX > highX {
		return publicStep{}, secretStep{}, errors.New("slider_fit reachable target range empty")
	}

	for attempt := 0; attempt < 120; attempt++ {
		kindIdx, err := randIntn(len(puzzleShapes))
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		targetKind := puzzleShapes[kindIdx]
		targetRot, err := randFloat(-0.24, 0.24)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		targetScale, err := randFloat(0.80, 0.95)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		txOffset, err := randIntn(highX - lowX + 1)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		targetX := lowX + txOffset
		if targetX < pieceW/2 || targetX > sliderFitWidth-pieceW/2 {
			continue
		}
		target := sliderGap{
			kind: targetKind, cx: float64(targetX), cy: sliderFitTargetY,
			scale: targetScale, rot: targetRot,
			r: gapRadius(targetKind, targetScale),
		}

		others := make([]int, 0, len(puzzleShapes)-1)
		for i, k := range puzzleShapes {
			if k != targetKind {
				others = append(others, i)
			}
		}
		if err := shuffleSlice(len(others), func(i, j int) {
			others[i], others[j] = others[j], others[i]
		}); err != nil {
			return publicStep{}, secretStep{}, err
		}
		extraDecoys, err := randIntn(2)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		nDecoys := 2 + extraDecoys // 2..3
		if nDecoys > len(others) {
			nDecoys = len(others)
		}

		gaps := []sliderGap{target}
		layoutOK := true
		for i := 0; i < nDecoys; i++ {
			kind := puzzleShapes[others[i]]
			decRot, err := randFloat(-0.5, 0.5)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			decScale, err := randFloat(0.62, 0.90)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			if math.Abs(decScale-targetScale) < 0.06 {
				decScale = targetScale - 0.08
			}
			r := gapRadius(kind, decScale)
			placed := false
			for tries := 0; tries < 700; tries++ {
				cx, err := randFloat(r+8, sliderFitWidth-r-8)
				if err != nil {
					return publicStep{}, secretStep{}, err
				}
				cy, err := randFloat(r+8, sliderFitHeight-r-8)
				if err != nil {
					return publicStep{}, secretStep{}, err
				}
				clear := true
				for _, g := range gaps {
					minDist := r + g.r + 12
					dx, dy := cx-g.cx, cy-g.cy
					if dx*dx+dy*dy < minDist*minDist {
						clear = false
						break
					}
				}
				if clear {
					gaps = append(gaps, sliderGap{
						kind: kind, cx: cx, cy: cy,
						scale: decScale, rot: decRot, r: r,
					})
					placed = true
					break
				}
			}
			if !placed {
				layoutOK = false
				break
			}
		}
		if !layoutOK {
			continue
		}

		bg := newCanvas(sliderFitWidth, sliderFitHeight, rgb(0x3E, 0x46, 0x52))
		tint, _, err := drawCamoBackgroundPalette(bg, false)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		styles := make([]sliderGapStyle, len(gaps))
		for i := range gaps {
			st, err := randomGapStyle(tint)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			styles[i] = st
		}
		for i, g := range gaps {
			st := styles[i]
			polys := transformPolys(puzzleShapePolys(g.kind), g.cx, g.cy, g.scale, g.rot)
			fill := func(px, py int) color.RGBA {
				return gapFillColor(st, px, py)
			}
			edge := func(px, py int, fillCol color.RGBA) (color.RGBA, bool) {
				return gapEdgeColor(st, px, py, fillCol)
			}
			paintSilhouetteStyled(bg, polys, st.edgeWidth, fill, edge)
		}
		img, err := pngDataURI(bg.image())
		if err != nil {
			return publicStep{}, secretStep{}, err
		}

		mainIdx, err := randIntn(len(sliderPieceColors))
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		accentOffset, err := randIntn(len(sliderPieceColors) - 1)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		accentIdx := (mainIdx + 1 + accentOffset) % len(sliderPieceColors)
		mainCol, err := jitterColor(sliderPieceColors[mainIdx], 10)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		accentCol, err := jitterColor(sliderPieceColors[accentIdx], 10)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		pattern, err := randIntn(3)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		pieceFill := func(px, py int) color.RGBA {
			switch pattern {
			case 0:
				if ((px+py)/12)%2 == 0 {
					return accentCol
				}
			case 1:
				if ((px/16)+(py/16))%2 == 0 {
					return accentCol
				}
			default:
				if px%18 < 7 && py%18 < 7 {
					return accentCol
				}
			}
			return mainCol
		}
		pieceOutline := rgb(0x1E, 0x1E, 0x26)
		pieceCanvas := newTransparentCanvas(pieceW, pieceH)
		piecePolys := transformPolys(
			puzzleShapePolys(targetKind),
			float64(pieceW)/2, float64(pieceH)/2, targetScale, targetRot,
		)
		paintSilhouette(pieceCanvas, piecePolys, 4, pieceFill, pieceOutline)
		pieceURI, err := pngDataURI(pieceCanvas.image())
		if err != nil {
			return publicStep{}, secretStep{}, err
		}

		promptIdx, err := randIntn(len(sliderFitPrompts))
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		prompt := sliderFitPrompts[promptIdx]
		pub := publicStep{
			Family:      familySliderFit,
			Kind:        "slider",
			Prompt:      prompt,
			Image:       img,
			Piece:       pieceURI,
			Width:       sliderFitWidth,
			Height:      sliderFitHeight,
			PieceWidth:  pieceW,
			PieceHeight: pieceH,
		}
		targetPt := [2]int{targetX, sliderFitTargetY}
		sec := secretStep{
			Family:    familySliderFit,
			Target:    &targetPt,
			Width:     sliderFitWidth,
			Height:    sliderFitHeight,
			Tolerance: sliderFitTolerance,
		}
		return pub, sec, nil
	}
	return publicStep{}, secretStep{}, errors.New("could not generate a valid slider_fit layout")
}
