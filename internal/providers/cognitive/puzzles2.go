package cognitive

import (
	"errors"
	"fmt"
	"image/color"
	"math"
	"sort"
)

const (
	clickOrderWidth  = 420
	clickOrderHeight = 300
	dotCountWidth    = 420
	dotCountHeight   = 300
	blockFitWidth    = 420
	blockFitHeight   = 300

	blockFitTileSize = 84
	blockFitGap      = 10

	shapeOutlinePad = 2.0
)

const (
	shapeCircle   = "circle"
	shapeSquare   = "square"
	shapeTriangle = "triangle"
	shapeDiamond  = "diamond"
	shapeHexagon  = "hexagon"
)

var shapeKinds = []string{shapeCircle, shapeSquare, shapeTriangle, shapeDiamond, shapeHexagon}

func shapeNamePlural(kind string) string { return kind + "s" }

type namedShapeColor struct {
	name string
	col  color.RGBA
}

// Vivid, hue-distinct colors with unambiguous names for dot_count prompts.
var namedShapeColors = []namedShapeColor{
	{"red", rgb(0xD6, 0x27, 0x2B)},
	{"blue", rgb(0x1D, 0x5F, 0xD6)},
	{"green", rgb(0x1E, 0x8E, 0x3E)},
	{"orange", rgb(0xE8, 0x65, 0x0A)},
	{"purple", rgb(0x7B, 0x2F, 0xB3)},
	{"teal", rgb(0x0E, 0x86, 0x8C)},
	{"yellow", rgb(0xE0, 0xA8, 0x00)},
	{"pink", rgb(0xD6, 0x3F, 0x8A)},
}

// Decoy colors for click_order: a separate, muted-ish set from the target palette.
var decoyOrderColors = []color.RGBA{
	rgb(0x6B, 0x7A, 0xA1),
	rgb(0x8D, 0x6E, 0x4B),
	rgb(0x7C, 0x8B, 0x4E),
	rgb(0x9A, 0x6D, 0x8F),
	rgb(0x5C, 0x7C, 0x89),
	rgb(0xA8, 0x5A, 0x4B),
}

// Dark, opaque foreground occluders, never close to the light backgrounds.
var occluderColors = []color.RGBA{
	rgb(0x3B, 0x4A, 0x5E),
	rgb(0x4A, 0x3F, 0x55),
	rgb(0x5A, 0x46, 0x36),
	rgb(0x2F, 0x4F, 0x4A),
	rgb(0x52, 0x44, 0x5B),
	rgb(0x3F, 0x4A, 0x3A),
}

var lightBgTints = []color.RGBA{
	rgb(0xF6, 0xF1, 0xE7),
	rgb(0xEE, 0xF4, 0xF8),
	rgb(0xF3, 0xEF, 0xF9),
	rgb(0xEF, 0xF6, 0xEC),
	rgb(0xFB, 0xF0, 0xEE),
	rgb(0xF2, 0xF5, 0xF0),
	rgb(0xE9, 0xF3, 0xF3),
	rgb(0xF7, 0xF3, 0xE3),
}

var tileBgTints = []color.RGBA{
	rgb(0xFD, 0xFC, 0xF8),
	rgb(0xF7, 0xFA, 0xFD),
	rgb(0xFC, 0xF8, 0xFD),
	rgb(0xF8, 0xFD, 0xF7),
	rgb(0xFD, 0xFB, 0xF2),
	rgb(0xFA, 0xF9, 0xF5),
}

var tileBorderColors = []color.RGBA{
	rgb(0x33, 0x41, 0x55),
	rgb(0x5B, 0x3A, 0x6B),
	rgb(0x1F, 0x5F, 0x62),
	rgb(0x6B, 0x4B, 0x32),
	rgb(0x2B, 0x3E, 0x68),
	rgb(0x7A, 0x2E, 0x3A),
}

func randomLightTint() (color.RGBA, error) {
	idx, err := randIntn(len(lightBgTints))
	if err != nil {
		return color.RGBA{}, err
	}
	base := lightBgTints[idx]
	jitter := func(v uint8) (uint8, error) {
		f, err := randFloat(-2.5, 2.5)
		if err != nil {
			return 0, err
		}
		n := float64(v) + f
		if n < 0 {
			n = 0
		}
		if n > 255 {
			n = 255
		}
		return uint8(math.Round(n)), nil
	}
	r, err := jitter(base.R)
	if err != nil {
		return color.RGBA{}, err
	}
	g, err := jitter(base.G)
	if err != nil {
		return color.RGBA{}, err
	}
	b, err := jitter(base.B)
	if err != nil {
		return color.RGBA{}, err
	}
	return color.RGBA{R: r, G: g, B: b, A: 255}, nil
}

func regularPolygon(cx, cy, rx, ry float64, n int, rot float64) [][2]float64 {
	pts := make([][2]float64, n)
	for i := 0; i < n; i++ {
		a := rot + 2*math.Pi*float64(i)/float64(n)
		pts[i] = [2]float64{cx + rx*math.Cos(a), cy + ry*math.Sin(a)}
	}
	return pts
}

// drawShape draws a shape inscribed in a circle of radius radius around
// (cx, cy), so every shape kind shares the same bounding radius.
func drawShape(c *canvas, kind string, cx, cy, radius, rot float64, col color.RGBA) {
	switch kind {
	case shapeCircle:
		c.ellipse(cx, cy, radius, radius, col)
	case shapeSquare:
		c.polygon(regularPolygon(cx, cy, radius, radius, 4, rot+math.Pi/4), col)
	case shapeTriangle:
		c.polygon(regularPolygon(cx, cy, radius, radius, 3, rot-math.Pi/2), col)
	case shapeDiamond:
		c.polygon(regularPolygon(cx, cy, radius, radius, 4, rot), col)
	case shapeHexagon:
		c.polygon(regularPolygon(cx, cy, radius, radius, 6, rot), col)
	}
}

func drawOutlinedShape(c *canvas, kind string, cx, cy, radius, rot float64, col color.RGBA) {
	drawShape(c, kind, cx, cy, radius+2.6, rot, rgb(0xFB, 0xFB, 0xFA))
	drawShape(c, kind, cx, cy, radius+1.6, rot, shade(col, 0.42))
	drawShape(c, kind, cx, cy, radius, rot, col)
}

// --- click_order ---

type orderShape struct {
	kind     string
	cx, cy   float64
	size     float64
	rot      float64
	col      color.RGBA
	isTarget bool
	rank     int // ascending-size rank for targets, -1 for decoys
}

func orderShapeRotation(kind string) (float64, error) {
	switch kind {
	case shapeTriangle, shapeDiamond:
		return randFloat(-0.20, 0.20)
	case shapeSquare, shapeHexagon:
		return randFloat(-0.07, 0.07)
	default:
		return 0, nil
	}
}

// randomOrderSizes returns n ascending sizes spanning [14,38] with adjacent
// gaps of at least 4px, randomizing the extra slack across the gaps.
func randomOrderSizes(n int) ([]float64, error) {
	const minSize, maxSize, minGap = 14.0, 38.0, 4.0
	if n < 2 {
		return nil, errors.New("click_order needs at least two sizes")
	}
	slack := (maxSize - minSize) - float64(n-1)*minGap
	weights := make([]float64, n-1)
	total := 0.0
	for i := range weights {
		u, err := randUnit()
		if err != nil {
			return nil, err
		}
		weights[i] = u + 0.05
		total += weights[i]
	}
	sizes := make([]float64, n)
	cum := 0.0
	for i := 0; i < n-1; i++ {
		sizes[i] = minSize + float64(i)*minGap + slack*cum/total
		cum += weights[i]
	}
	sizes[n-1] = maxSize
	for i := 1; i < n; i++ {
		if sizes[i]-sizes[i-1] < minGap-1e-9 {
			return nil, errors.New("click_order sizes not spaced enough")
		}
	}
	return sizes, nil
}

func generateClickOrder() (publicStep, secretStep, error) {
	targetShapeIdx, err := randIntn(len(shapeKinds))
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	targetKind := shapeKinds[targetShapeIdx]
	otherKinds := make([]string, 0, len(shapeKinds)-1)
	for _, k := range shapeKinds {
		if k != targetKind {
			otherKinds = append(otherKinds, k)
		}
	}
	decoyKindIdx, err := randIntn(len(otherKinds))
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	decoyKind := otherKinds[decoyKindIdx]

	dirIdx, err := randIntn(2)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	extraTargets, err := randIntn(3)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	nTargets := 5 + extraTargets
	extraDecoys, err := randIntn(3)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	nDecoys := 2 + extraDecoys

	sizes, err := randomOrderSizes(nTargets)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}

	for attempt := 0; attempt < 80; attempt++ {
		bg, err := randomLightTint()
		if err != nil {
			return publicStep{}, secretStep{}, err
		}

		// Distinct target colors from the named vivid palette.
		colorIdx := make([]int, len(namedShapeColors))
		for i := range colorIdx {
			colorIdx[i] = i
		}
		if err := shuffleSlice(len(colorIdx), func(i, j int) {
			colorIdx[i], colorIdx[j] = colorIdx[j], colorIdx[i]
		}); err != nil {
			return publicStep{}, secretStep{}, err
		}
		decoyColorIdx := make([]int, len(decoyOrderColors))
		for i := range decoyColorIdx {
			decoyColorIdx[i] = i
		}
		if err := shuffleSlice(len(decoyColorIdx), func(i, j int) {
			decoyColorIdx[i], decoyColorIdx[j] = decoyColorIdx[j], decoyColorIdx[i]
		}); err != nil {
			return publicStep{}, secretStep{}, err
		}

		specs := make([]orderShape, 0, nTargets+nDecoys)
		for i := 0; i < nTargets; i++ {
			specs = append(specs, orderShape{
				kind:     targetKind,
				size:     sizes[i],
				col:      namedShapeColors[colorIdx[i%len(colorIdx)]].col,
				isTarget: true,
				rank:     i,
			})
		}
		for i := 0; i < nDecoys; i++ {
			size, err := randFloat(13, 28)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			specs = append(specs, orderShape{
				kind: decoyKind,
				size: size,
				col:  decoyOrderColors[decoyColorIdx[i%len(decoyColorIdx)]],
				rank: -1,
			})
		}

		// Pack larger shapes first to make rejection placement reliable.
		placeOrder := make([]int, len(specs))
		for i := range placeOrder {
			placeOrder[i] = i
		}
		sort.SliceStable(placeOrder, func(a, b int) bool {
			return specs[placeOrder[a]].size > specs[placeOrder[b]].size
		})

		placed := make([]orderShape, 0, len(specs))
		layoutOK := true
		for _, idx := range placeOrder {
			sh := specs[idx]
			rot, err := orderShapeRotation(sh.kind)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			sh.rot = rot
			r := sh.size + shapeOutlinePad
			ok := false
			for tries := 0; tries < 900; tries++ {
				cx, err := randFloat(r+10, float64(clickOrderWidth)-r-10)
				if err != nil {
					return publicStep{}, secretStep{}, err
				}
				cy, err := randFloat(r+10, float64(clickOrderHeight)-r-10)
				if err != nil {
					return publicStep{}, secretStep{}, err
				}
				clear := true
				for _, p := range placed {
					minDist := r + p.size + shapeOutlinePad + 6
					dx, dy := cx-p.cx, cy-p.cy
					if dx*dx+dy*dy < minDist*minDist {
						clear = false
						break
					}
				}
				if clear {
					sh.cx, sh.cy = cx, cy
					placed = append(placed, sh)
					ok = true
					break
				}
			}
			if !ok {
				layoutOK = false
				break
			}
		}
		if !layoutOK {
			continue
		}

		byRank := make([][2]int, nTargets)
		for _, sh := range placed {
			if !sh.isTarget {
				continue
			}
			byRank[sh.rank] = [2]int{
				int(math.Round(sh.cx)),
				int(math.Round(sh.cy)),
			}
		}
		ordered := make([][2]int, nTargets)
		for i := 0; i < nTargets; i++ {
			rank := i
			if dirIdx == 1 {
				rank = nTargets - 1 - i
			}
			ordered[i] = byRank[rank]
		}
		if !validClickOrderTargets(ordered, clickOrderWidth, clickOrderHeight) {
			continue
		}

		c := newCanvas(clickOrderWidth, clickOrderHeight, bg)
		if err := drawCamoBackground(c, true); err != nil {
			return publicStep{}, secretStep{}, err
		}
		for _, sh := range placed {
			drawOutlinedShape(c, sh.kind, sh.cx, sh.cy, sh.size, sh.rot, sh.col)
		}
		img, err := pngDataURI(c.image())
		if err != nil {
			return publicStep{}, secretStep{}, err
		}

		direction := "from smallest to largest."
		if dirIdx == 1 {
			direction = "from largest to smallest."
		}
		pub := publicStep{
			Family: familyClickOrder,
			Kind:   "order",
			Prompt: fmt.Sprintf("Click the %s %s", shapeNamePlural(targetKind), direction),
			Image:  img,
			Width:  clickOrderWidth,
			Height: clickOrderHeight,
		}
		sec := secretStep{
			Family:  familyClickOrder,
			Targets: ordered,
			Width:   clickOrderWidth,
			Height:  clickOrderHeight,
		}
		return pub, sec, nil
	}
	return publicStep{}, secretStep{}, errors.New("could not generate a valid click_order layout")
}

func validClickOrderTargets(targets [][2]int, w, h int) bool {
	if len(targets) == 0 {
		return false
	}
	seen := make(map[[2]int]bool, len(targets))
	for _, t := range targets {
		if t[0] < 0 || t[0] >= w || t[1] < 0 || t[1] >= h || seen[t] {
			return false
		}
		seen[t] = true
	}
	return true
}

// --- dot_count ---

type occluder struct {
	kind        string // "rect", "ellipse", "hexagon"
	cx, cy      float64
	rx, ry, rot float64
	col         color.RGBA
}

func (o occluder) boundRadius() float64 {
	if o.kind == "rect" {
		return math.Hypot(o.rx, o.ry)
	}
	return math.Max(o.rx, o.ry)
}

// occluderContains reports whether (x, y) lies inside o shrunk by inset pixels.
func occluderContains(o occluder, x, y, inset float64) bool {
	switch o.kind {
	case "rect":
		rx, ry := o.rx-inset, o.ry-inset
		if rx <= 0 || ry <= 0 {
			return false
		}
		return math.Abs(x-o.cx) <= rx && math.Abs(y-o.cy) <= ry
	case "ellipse":
		rx, ry := o.rx-inset, o.ry-inset
		if rx <= 0 || ry <= 0 {
			return false
		}
		dx, dy := (x-o.cx)/rx, (y-o.cy)/ry
		return dx*dx+dy*dy <= 1
	case "hexagon":
		rx, ry := o.rx-inset, o.ry-inset
		if rx <= 0 || ry <= 0 {
			return false
		}
		return pointInPolygon(x, y, regularPolygon(o.cx, o.cy, rx, ry, 6, o.rot))
	}
	return false
}

// occluderCoversShape deterministically verifies that o completely covers a
// shape of the given size centred at (cx, cy), including its outline and an
// antialiasing safety margin.
func occluderCoversShape(o occluder, cx, cy, size float64) bool {
	r := size + shapeOutlinePad + 1.5
	if !occluderContains(o, cx, cy, 1) {
		return false
	}
	const samples = 64
	for i := 0; i < samples; i++ {
		a := 2 * math.Pi * float64(i) / samples
		if !occluderContains(o, cx+r*math.Cos(a), cy+r*math.Sin(a), 1) {
			return false
		}
	}
	return true
}

func circleIntersectsOccluder(o occluder, cx, cy, r float64) bool {
	if occluderContains(o, cx, cy, -3) {
		return true
	}
	const samples = 32
	for i := 0; i < samples; i++ {
		a := 2 * math.Pi * float64(i) / samples
		if occluderContains(o, cx+r*math.Cos(a), cy+r*math.Sin(a), -3) {
			return true
		}
	}
	return false
}

func drawOccluder(c *canvas, o occluder) {
	switch o.kind {
	case "rect":
		c.rect(o.cx-o.rx, o.cy-o.ry, o.cx+o.rx, o.cy+o.ry, o.col)
	case "ellipse":
		c.ellipse(o.cx, o.cy, o.rx, o.ry, o.col)
	case "hexagon":
		c.polygon(regularPolygon(o.cx, o.cy, o.rx, o.ry, 6, o.rot), o.col)
	}
}

func placeOccluders(n int) ([]occluder, bool, error) {
	colorIdx := make([]int, len(occluderColors))
	for i := range colorIdx {
		colorIdx[i] = i
	}
	if err := shuffleSlice(len(colorIdx), func(i, j int) {
		colorIdx[i], colorIdx[j] = colorIdx[j], colorIdx[i]
	}); err != nil {
		return nil, false, err
	}
	occs := make([]occluder, 0, n)
	for i := 0; i < n; i++ {
		kindIdx, err := randIntn(3)
		if err != nil {
			return nil, false, err
		}
		placed := false
		for tries := 0; tries < 600; tries++ {
			o := occluder{col: occluderColors[colorIdx[i%len(colorIdx)]]}
			switch kindIdx {
			case 0:
				o.kind = "rect"
				o.rx, err = randFloat(40, 50)
				if err != nil {
					return nil, false, err
				}
				o.ry, err = randFloat(32, 42)
				if err != nil {
					return nil, false, err
				}
			case 1:
				o.kind = "ellipse"
				o.rx, err = randFloat(42, 52)
				if err != nil {
					return nil, false, err
				}
				o.ry, err = randFloat(34, 44)
				if err != nil {
					return nil, false, err
				}
			default:
				o.kind = "hexagon"
				o.rx, err = randFloat(42, 52)
				if err != nil {
					return nil, false, err
				}
				o.ry, err = randFloat(34, 44)
				if err != nil {
					return nil, false, err
				}
				o.rot, err = randFloat(0, math.Pi/3)
				if err != nil {
					return nil, false, err
				}
			}
			b := o.boundRadius()
			o.cx, err = randFloat(b+8, float64(dotCountWidth)-b-8)
			if err != nil {
				return nil, false, err
			}
			o.cy, err = randFloat(b+8, float64(dotCountHeight)-b-8)
			if err != nil {
				return nil, false, err
			}
			clear := true
			for _, p := range occs {
				minDist := b + p.boundRadius() + 10
				dx, dy := o.cx-p.cx, o.cy-p.cy
				if dx*dx+dy*dy < minDist*minDist {
					clear = false
					break
				}
			}
			if clear {
				occs = append(occs, o)
				placed = true
				break
			}
		}
		if !placed {
			return nil, false, nil
		}
	}
	return occs, true, nil
}

func placeHiddenTarget(o occluder, size float64) (float64, float64, bool, error) {
	for tries := 0; tries < 400; tries++ {
		cx, err := randFloat(o.cx-o.rx+4, o.cx+o.rx-4)
		if err != nil {
			return 0, 0, false, err
		}
		cy, err := randFloat(o.cy-o.ry+4, o.cy+o.ry-4)
		if err != nil {
			return 0, 0, false, err
		}
		if occluderCoversShape(o, cx, cy, size) {
			return cx, cy, true, nil
		}
	}
	return 0, 0, false, nil
}

type dotShape struct {
	kind     string
	cx, cy   float64
	size     float64
	rot      float64
	col      color.RGBA
	isTarget bool
	isHidden bool
}

type dotCombo struct {
	kind string
	col  color.RGBA
}

func dotDecoyCombos(targetKind string, targetColor color.RGBA, count int) ([]dotCombo, error) {
	colorOrder := make([]int, len(namedShapeColors))
	for i := range colorOrder {
		colorOrder[i] = i
	}
	if err := shuffleSlice(len(colorOrder), func(i, j int) {
		colorOrder[i], colorOrder[j] = colorOrder[j], colorOrder[i]
	}); err != nil {
		return nil, err
	}
	// Interleave rounds across colors so any prefix covers many colors.
	shapeOrders := make([][]string, len(colorOrder))
	for ci := range colorOrder {
		order := append([]string(nil), shapeKinds...)
		if err := shuffleSlice(len(order), func(i, j int) {
			order[i], order[j] = order[j], order[i]
		}); err != nil {
			return nil, err
		}
		shapeOrders[ci] = order
	}
	combos := make([]dotCombo, 0, len(colorOrder)*len(shapeKinds)-1)
	for round := 0; round < len(shapeKinds); round++ {
		for ci, colorIdx := range colorOrder {
			nc := namedShapeColors[colorIdx]
			kind := shapeOrders[ci][round]
			if nc.col == targetColor && kind == targetKind {
				continue
			}
			combos = append(combos, dotCombo{kind: kind, col: nc.col})
		}
	}
	if count > len(combos) {
		return nil, errors.New("too many dot_count decoys")
	}
	return combos[:count], nil
}

func generateDotCount() (publicStep, secretStep, error) {
	targetColorIdx, err := randIntn(len(namedShapeColors))
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	targetColor := namedShapeColors[targetColorIdx]
	targetShapeIdx, err := randIntn(len(shapeKinds))
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	targetKind := shapeKinds[targetShapeIdx]

	visibleTargets, err := randIntn(6) // 0..5
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	visibleTargets += 3               // 3..8
	hiddenTargets, err := randIntn(3) // 0..2
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	hiddenTargets += 1               // 1..3
	totalShapes, err := randIntn(15) // 0..14
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	totalShapes += 18 // 18..32
	decoyCount := totalShapes - visibleTargets - hiddenTargets
	decoyCombos, err := dotDecoyCombos(targetKind, targetColor.col, decoyCount)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}

	for attempt := 0; attempt < 80; attempt++ {
		bg, err := randomLightTint()
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		occs, ok, err := placeOccluders(hiddenTargets)
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		if !ok {
			continue
		}

		hiddenShapes := make([]dotShape, 0, hiddenTargets)
		layoutOK := true
		for _, o := range occs {
			size, err := randFloat(8, 12.5)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			cx, cy, ok, err := placeHiddenTarget(o, size)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			if !ok || !occluderCoversShape(o, cx, cy, size) {
				layoutOK = false
				break
			}
			hiddenShapes = append(hiddenShapes, dotShape{
				kind: targetKind, cx: cx, cy: cy, size: size,
				col: targetColor.col, isTarget: true, isHidden: true,
			})
		}
		if !layoutOK {
			continue
		}

		visibleShapes := make([]dotShape, 0, visibleTargets+decoyCount)
		placeVisible := func(kind string, col color.RGBA, isTarget bool) (dotShape, bool, error) {
			size, err := randFloat(7, 14)
			if err != nil {
				return dotShape{}, false, err
			}
			rot, err := orderShapeRotation(kind)
			if err != nil {
				return dotShape{}, false, err
			}
			r := size + shapeOutlinePad
			for tries := 0; tries < 600; tries++ {
				cx, err := randFloat(r+4, float64(dotCountWidth)-r-4)
				if err != nil {
					return dotShape{}, false, err
				}
				cy, err := randFloat(r+4, float64(dotCountHeight)-r-4)
				if err != nil {
					return dotShape{}, false, err
				}
				clear := true
				for _, o := range occs {
					dx, dy := cx-o.cx, cy-o.cy
					minDist := o.boundRadius() + r + 5
					if dx*dx+dy*dy < minDist*minDist {
						clear = false
						break
					}
					if circleIntersectsOccluder(o, cx, cy, r+3) {
						clear = false
						break
					}
				}
				if !clear {
					continue
				}
				for _, p := range visibleShapes {
					minDist := r + p.size + shapeOutlinePad + 4
					dx, dy := cx-p.cx, cy-p.cy
					if dx*dx+dy*dy < minDist*minDist {
						clear = false
						break
					}
				}
				if clear {
					return dotShape{
						kind: kind, cx: cx, cy: cy, size: size, rot: rot,
						col: col, isTarget: isTarget,
					}, true, nil
				}
			}
			return dotShape{}, false, nil
		}

		for i := 0; i < visibleTargets; i++ {
			sh, ok, err := placeVisible(targetKind, targetColor.col, true)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			if !ok {
				layoutOK = false
				break
			}
			visibleShapes = append(visibleShapes, sh)
		}
		if !layoutOK {
			continue
		}
		for _, combo := range decoyCombos {
			sh, ok, err := placeVisible(combo.kind, combo.col, false)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			if !ok {
				layoutOK = false
				break
			}
			visibleShapes = append(visibleShapes, sh)
		}
		if !layoutOK {
			continue
		}

		// Deterministic final check: every hidden target fully covered by an
		// occluder, no visible target touching any occluder.
		visibleCount := 0
		for _, sh := range visibleShapes {
			if !sh.isTarget {
				continue
			}
			visibleCount++
			for _, o := range occs {
				if circleIntersectsOccluder(o, sh.cx, sh.cy, sh.size+shapeOutlinePad+3) {
					layoutOK = false
					break
				}
			}
			if !layoutOK {
				break
			}
		}
		if !layoutOK || visibleCount != visibleTargets {
			continue
		}
		coveredHidden := 0
		for _, sh := range hiddenShapes {
			for _, o := range occs {
				if occluderCoversShape(o, sh.cx, sh.cy, sh.size) {
					coveredHidden++
					break
				}
			}
		}
		if coveredHidden != hiddenTargets {
			continue
		}
		if len(hiddenShapes)+len(visibleShapes) < 18 || len(hiddenShapes)+len(visibleShapes) > 32 {
			continue
		}

		c := newCanvas(dotCountWidth, dotCountHeight, bg)
		if err := drawCamoBackground(c, true); err != nil {
			return publicStep{}, secretStep{}, err
		}
		all := make([]dotShape, 0, len(hiddenShapes)+len(visibleShapes))
		all = append(all, hiddenShapes...)
		all = append(all, visibleShapes...)
		if err := shuffleSlice(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] }); err != nil {
			return publicStep{}, secretStep{}, err
		}
		for _, sh := range all {
			drawOutlinedShape(c, sh.kind, sh.cx, sh.cy, sh.size, sh.rot, sh.col)
		}
		for _, o := range occs {
			drawOccluder(c, o)
		}
		img, err := pngDataURI(c.image())
		if err != nil {
			return publicStep{}, secretStep{}, err
		}

		count := visibleCount
		pub := publicStep{
			Family: familyDotCount,
			Kind:   "count",
			Prompt: fmt.Sprintf("How many %s %s are visible?", targetColor.name, shapeNamePlural(targetKind)),
			Image:  img,
			Width:  dotCountWidth,
			Height: dotCountHeight,
		}
		sec := secretStep{
			Family: familyDotCount,
			Count:  &count,
			Width:  dotCountWidth,
			Height: dotCountHeight,
		}
		return pub, sec, nil
	}
	return publicStep{}, secretStep{}, errors.New("could not generate a valid dot_count layout")
}

// --- block_fit ---

type tileStyle struct {
	tileBg    color.RGBA
	border    color.RGBA
	dash      color.RGBA
	dotCol    color.RGBA
	dotCorner int
	shapeRot  float64
	shapeSize float64
	texture   int
}

type tileContent struct {
	shape string
	col   color.RGBA
	dots  int
}

func drawDashedLine(c *canvas, x0, y0, x1, y1, width, dash, gap float64, col color.RGBA) {
	dx, dy := x1-x0, y1-y0
	length := math.Hypot(dx, dy)
	if length <= 0 {
		return
	}
	ux, uy := dx/length, dy/length
	for pos := 0.0; pos < length; pos += dash + gap {
		end := pos + dash
		if end > length {
			end = length
		}
		c.segment(x0+ux*pos, y0+uy*pos, x0+ux*end, y0+uy*end, width, col)
	}
}

func drawQuestionMark(c *canvas, cx, cy, s float64, col color.RGBA) {
	lineW := 0.13 * s
	ccx, ccy := cx, cy-0.24*s
	arcR := 0.42 * s
	prevX, prevY := 0.0, 0.0
	const arcStart, arcEnd = 185.0, 410.0
	for i := 0; i <= 24; i++ {
		deg := arcStart + (arcEnd-arcStart)*float64(i)/24
		rad := deg * math.Pi / 180
		px, py := ccx+arcR*math.Cos(rad), ccy+arcR*math.Sin(rad)
		if i > 0 {
			c.segment(prevX, prevY, px, py, lineW, col)
		}
		prevX, prevY = px, py
	}
	// Connect the hook to the stem and down to the dot.
	stemTopX, stemTopY := cx, cy+0.06*s
	stemBotX, stemBotY := cx, cy+0.28*s
	c.segment(prevX, prevY, stemTopX, stemTopY, lineW, col)
	c.segment(stemTopX, stemTopY, stemBotX, stemBotY, lineW, col)
	c.ellipse(cx, cy+0.52*s, 0.13*s, 0.13*s, col)
}

func drawTileTexture(c *canvas, x0, y0, size float64, st tileStyle) {
	base := shade(st.tileBg, 0.935)
	const inset = 4.0
	switch st.texture {
	case 0:
		for y := y0 + inset; y+3 <= y0+size-inset; y += 10 {
			c.rect(x0+inset, y, x0+size-inset, y+3, base)
		}
	case 1:
		const step = 10.0
		for gy := 0; float64(gy+1)*step <= size-2*inset; gy++ {
			for gx := 0; float64(gx+1)*step <= size-2*inset; gx++ {
				if (gx+gy)%2 == 0 {
					c.rect(
						x0+inset+float64(gx)*step,
						y0+inset+float64(gy)*step,
						x0+inset+float64(gx+1)*step,
						y0+inset+float64(gy+1)*step,
						base,
					)
				}
			}
		}
	default:
		const step = 9.0
		for gy := 0.0; y0+inset+gy+2 <= y0+size-inset; gy += step {
			for gx := 0.0; x0+inset+gx+2 <= x0+size-inset; gx += step {
				c.ellipse(x0+inset+gx+2, y0+inset+gy+2, 1.7, 1.7, base)
			}
		}
	}
}

func drawTile(c *canvas, x0, y0, size float64, st tileStyle, tc tileContent, blank bool) {
	c.rect(x0, y0, x0+size, y0+size, st.tileBg)
	drawTileTexture(c, x0, y0, size, st)
	if blank {
		inset := 3.0
		drawDashedLine(c, x0+inset, y0+inset, x0+size-inset, y0+inset, 2.6, 9, 6, st.dash)
		drawDashedLine(c, x0+size-inset, y0+inset, x0+size-inset, y0+size-inset, 2.6, 9, 6, st.dash)
		drawDashedLine(c, x0+size-inset, y0+size-inset, x0+inset, y0+size-inset, 2.6, 9, 6, st.dash)
		drawDashedLine(c, x0+inset, y0+size-inset, x0+inset, y0+inset, 2.6, 9, 6, st.dash)
		drawQuestionMark(c, x0+size/2, y0+size/2, size*0.36, st.dash)
		return
	}
	const (
		inset = 2.0
		bw    = 2.4
	)
	c.rect(x0+inset, y0+inset, x0+size-inset, y0+inset+bw, st.border)
	c.rect(x0+inset, y0+size-inset-bw, x0+size-inset, y0+size-inset, st.border)
	c.rect(x0+inset, y0+inset, x0+inset+bw, y0+size-inset, st.border)
	c.rect(x0+size-inset-bw, y0+inset, x0+size-inset, y0+size-inset, st.border)

	drawOutlinedShape(c, tc.shape, x0+size/2, y0+size/2, st.shapeSize, st.shapeRot, tc.col)

	for i := 0; i < tc.dots; i++ {
		off := 12.0 + float64(i)*7.0
		var px, py float64
		switch st.dotCorner {
		case 0:
			px, py = x0+off, y0+12
		case 1:
			px, py = x0+size-off, y0+12
		case 2:
			px, py = x0+off, y0+size-12
		default:
			px, py = x0+size-off, y0+size-12
		}
		c.ellipse(px, py, 2.4, 2.4, st.dotCol)
	}
}

func blockFitCellContent(r, c int, rowPerm, colPerm []int, shapeSet []string, colorSet []namedShapeColor) tileContent {
	a, b := rowPerm[r], colPerm[c]
	shapeIdx := (a + b) % 3
	colorIdx := (a + 2*b) % 3
	dots := (a+b)%3 + 1
	return tileContent{
		shape: shapeSet[shapeIdx],
		col:   colorSet[colorIdx].col,
		dots:  dots,
	}
}

func generateBlockFit() (publicStep, secretStep, error) {
	shapeIdx := make([]int, len(shapeKinds))
	for i := range shapeIdx {
		shapeIdx[i] = i
	}
	if err := shuffleSlice(len(shapeIdx), func(i, j int) {
		shapeIdx[i], shapeIdx[j] = shapeIdx[j], shapeIdx[i]
	}); err != nil {
		return publicStep{}, secretStep{}, err
	}
	shapeSet := []string{shapeKinds[shapeIdx[0]], shapeKinds[shapeIdx[1]], shapeKinds[shapeIdx[2]]}

	colorIdx := make([]int, len(namedShapeColors))
	for i := range colorIdx {
		colorIdx[i] = i
	}
	if err := shuffleSlice(len(colorIdx), func(i, j int) {
		colorIdx[i], colorIdx[j] = colorIdx[j], colorIdx[i]
	}); err != nil {
		return publicStep{}, secretStep{}, err
	}
	colorSet := []namedShapeColor{
		namedShapeColors[colorIdx[0]],
		namedShapeColors[colorIdx[1]],
		namedShapeColors[colorIdx[2]],
	}

	rowPerm := []int{0, 1, 2}
	colPerm := []int{0, 1, 2}
	if err := shuffleSlice(3, func(i, j int) { rowPerm[i], rowPerm[j] = rowPerm[j], rowPerm[i] }); err != nil {
		return publicStep{}, secretStep{}, err
	}
	if err := shuffleSlice(3, func(i, j int) { colPerm[i], colPerm[j] = colPerm[j], colPerm[i] }); err != nil {
		return publicStep{}, secretStep{}, err
	}
	missingIdx, err := randIntn(9)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	missingR, missingC := missingIdx/3, missingIdx%3

	correct := blockFitCellContent(missingR, missingC, rowPerm, colPerm, shapeSet, colorSet)
	correctShapeIdx, correctColorIdx := -1, -1
	for i, s := range shapeSet {
		if s == correct.shape {
			correctShapeIdx = i
		}
	}
	for i, c := range colorSet {
		if c.col == correct.col {
			correctColorIdx = i
		}
	}
	if correctShapeIdx < 0 || correctColorIdx < 0 {
		return publicStep{}, secretStep{}, errors.New("block_fit correct cell not found")
	}

	// Three plausible distractors: right shape/wrong color, wrong shape/right
	// color, and wrong shape/wrong color.
	wrongColorIdx, err := randIntn(2)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	wrongShapeIdx, err := randIntn(2)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	otherColors := make([]int, 0, 2)
	otherShapes := make([]int, 0, 2)
	for i := 0; i < 3; i++ {
		if i != correctColorIdx {
			otherColors = append(otherColors, i)
		}
		if i != correctShapeIdx {
			otherShapes = append(otherShapes, i)
		}
	}
	altColor := otherColors[wrongColorIdx]
	altShape := otherShapes[wrongShapeIdx]
	bothShape, err := randIntn(2)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	bothColor, err := randIntn(2)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	distractors := []tileContent{
		{shape: correct.shape, col: colorSet[altColor].col, dots: correct.dots},
		{shape: shapeSet[altShape], col: correct.col, dots: correct.dots},
		{shape: shapeSet[otherShapes[bothShape]], col: colorSet[otherColors[bothColor]].col, dots: correct.dots},
	}

	style, err := randomTileStyle()
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	bg, err := randomLightTint()
	if err != nil {
		return publicStep{}, secretStep{}, err
	}

	contents := make([]tileContent, 0, defaultBlockFitOptions)
	contents = append(contents, correct)
	contents = append(contents, distractors...)
	order := []int{0, 1, 2, 3}
	if err := shuffleSlice(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] }); err != nil {
		return publicStep{}, secretStep{}, err
	}
	options := make([]string, defaultBlockFitOptions)
	correctChoice := -1
	for pos, idx := range order {
		if idx == 0 {
			correctChoice = pos
		}
		oc := newCanvas(blockFitTileSize, blockFitTileSize, style.tileBg)
		drawTile(oc, 0, 0, blockFitTileSize, style, contents[idx], false)
		uri, err := pngDataURI(oc.image())
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		options[pos] = uri
	}
	if correctChoice < 0 {
		return publicStep{}, secretStep{}, errors.New("block_fit correct option missing")
	}

	total := float64(3*blockFitTileSize + 2*blockFitGap)
	originX := (float64(blockFitWidth) - total) / 2
	originY := (float64(blockFitHeight) - total) / 2
	c := newCanvas(blockFitWidth, blockFitHeight, bg)
	if err := drawCamoBackground(c, true); err != nil {
		return publicStep{}, secretStep{}, err
	}
	for r := 0; r < 3; r++ {
		for col := 0; col < 3; col++ {
			x := originX + float64(col)*(blockFitTileSize+blockFitGap)
			y := originY + float64(r)*(blockFitTileSize+blockFitGap)
			if r == missingR && col == missingC {
				drawTile(c, x, y, blockFitTileSize, style, tileContent{}, true)
				continue
			}
			content := blockFitCellContent(r, col, rowPerm, colPerm, shapeSet, colorSet)
			drawTile(c, x, y, blockFitTileSize, style, content, false)
		}
	}
	img, err := pngDataURI(c.image())
	if err != nil {
		return publicStep{}, secretStep{}, err
	}

	choice := correctChoice
	pub := publicStep{
		Family:  familyBlockFit,
		Kind:    "choose",
		Prompt:  "Which tile completes the pattern?",
		Image:   img,
		Width:   blockFitWidth,
		Height:  blockFitHeight,
		Options: options,
	}
	sec := secretStep{
		Family:      familyBlockFit,
		Choice:      &choice,
		OptionCount: defaultBlockFitOptions,
	}
	return pub, sec, nil
}

func randomTileStyle() (tileStyle, error) {
	bgIdx, err := randIntn(len(tileBgTints))
	if err != nil {
		return tileStyle{}, err
	}
	borderIdx, err := randIntn(len(tileBorderColors))
	if err != nil {
		return tileStyle{}, err
	}
	dotsCorner, err := randIntn(4)
	if err != nil {
		return tileStyle{}, err
	}
	shapeRot, err := randFloat(-0.18, 0.18)
	if err != nil {
		return tileStyle{}, err
	}
	shapeSize, err := randFloat(20, 24)
	if err != nil {
		return tileStyle{}, err
	}
	texture, err := randIntn(3)
	if err != nil {
		return tileStyle{}, err
	}
	border := tileBorderColors[borderIdx]
	return tileStyle{
		tileBg:    tileBgTints[bgIdx],
		border:    border,
		dash:      border,
		dotCol:    shade(border, 0.72),
		dotCorner: dotsCorner,
		shapeRot:  shapeRot,
		shapeSize: shapeSize,
		texture:   texture,
	}, nil
}
