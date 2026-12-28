package cognitive

import (
	"errors"
	"fmt"
	"image/color"
	"math"
)

const (
	hiddenWidth     = 420
	hiddenHeight    = 300
	pathWidth       = 420
	pathHeight      = 300
	rotateWidth     = 320
	rotateHeight    = 260
	rotateRefWidth  = 160
	rotateRefHeight = 130
)

var catPalette = []color.RGBA{
	rgb(0xF2, 0xA6, 0x5A),
	rgb(0xE7, 0xC5, 0x54),
	rgb(0xA8, 0xC9, 0xA0),
	rgb(0xD9, 0x9A, 0xB0),
	rgb(0xA8, 0x98, 0xD8),
	rgb(0x7F, 0xB5, 0xD8),
	rgb(0xC9, 0x92, 0x72),
	rgb(0x86, 0xC5, 0xA6),
	rgb(0xE4, 0x8F, 0x7E),
	rgb(0xB9, 0xA6, 0x7C),
	rgb(0x95, 0xA8, 0xC6),
	rgb(0xD3, 0xA4, 0xC3),
}

var tracePalette = []struct {
	name string
	col  color.RGBA
}{
	{"blue", rgb(0x1F, 0x6B, 0xD8)},
	{"red", rgb(0xD9, 0x2B, 0x3A)},
	{"orange", rgb(0xEF, 0x82, 0x12)},
	{"green", rgb(0x2C, 0x9A, 0x4B)},
	{"purple", rgb(0x89, 0x3B, 0xC2)},
}

var shapePalette = []color.RGBA{
	rgb(0xD3, 0x2F, 0x2F),
	rgb(0xEF, 0x6C, 0x00),
	rgb(0xF9, 0xA8, 0x25),
	rgb(0x2E, 0x7D, 0x32),
	rgb(0x00, 0x79, 0x6B),
	rgb(0x02, 0x88, 0xD1),
	rgb(0x15, 0x65, 0xC0),
	rgb(0x30, 0x3F, 0x9F),
	rgb(0x6A, 0x1B, 0x9A),
	rgb(0xC2, 0x18, 0x5B),
	rgb(0x5D, 0x40, 0x37),
	rgb(0x55, 0x8B, 0x2F),
}

// --- hidden_clicks ---

type catSpec struct {
	cx, cy    float64
	rx, ry    float64
	head, ear color.RGBA
	eyeR      float64
	eyes      [2][2]float64
	ears      [2][][2]float64
}

// eyeFullyVisible reports whether an eye circle at pt with radius r is clear
// of every piece of a later-drawn face, including outlines and halo margins.
// Eyes failing this check are omitted entirely so no ambiguous sliver remains.
func eyeFullyVisible(pt [2]float64, r float64, later catSpec) bool {
	margin := r + 3.0
	if insideEllipse(pt[0], pt[1], later.cx, later.cy, later.rx+margin, later.ry+margin) {
		return false
	}
	for _, ear := range later.ears {
		if pointNearPolygon(pt[0], pt[1], margin, ear) {
			return false
		}
	}
	for _, eye := range later.eyes {
		dx, dy := pt[0]-eye[0], pt[1]-eye[1]
		rr := r + later.eyeR + 3.0
		if dx*dx+dy*dy <= rr*rr {
			return false
		}
	}
	return true
}

func pointNearPolygon(x, y, margin float64, pts [][2]float64) bool {
	if pointInPolygon(x, y, pts) {
		return true
	}
	for i := range pts {
		a, b := pts[i], pts[(i+1)%len(pts)]
		dx, dy := b[0]-a[0], b[1]-a[1]
		l2 := dx*dx + dy*dy
		t := 0.0
		if l2 > 0 {
			t = ((x-a[0])*dx + (y-a[1])*dy) / l2
			if t < 0 {
				t = 0
			} else if t > 1 {
				t = 1
			}
		}
		qx, qy := a[0]+t*dx, a[1]+t*dy
		ux, uy := x-qx, y-qy
		if ux*ux+uy*uy <= margin*margin {
			return true
		}
	}
	return false
}

func generateHiddenClicks() (publicStep, secretStep, error) {
	n, err := randIntn(3) // 0..2
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	nFaces := 4 + n

	for attempt := 0; attempt < 500; attempt++ {
		colors := make([]int, len(catPalette))
		for i := range colors {
			colors[i] = i
		}
		if err := shuffleSlice(len(colors), func(i, j int) {
			colors[i], colors[j] = colors[j], colors[i]
		}); err != nil {
			return publicStep{}, secretStep{}, err
		}

		faces := make([]catSpec, 0, nFaces)
		for i := 0; i < nFaces; i++ {
			rx, err := randFloat(42, 58)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			ry, err := randFloat(33, 46)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			cx, err := randFloat(rx+5, hiddenWidth-rx-5)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			cy, err := randFloat(ry*1.35+5, hiddenHeight-ry-5)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			head := catPalette[colors[i%len(colors)]]
			ear := shade(head, 0.84)
			eyeR := rx * 0.105
			eyeY := cy - ry*0.06
			offX := rx * 0.36
			ears := [2][][2]float64{
				{
					{cx - rx*0.80, cy - ry*0.35},
					{cx - rx*0.66, cy - ry*1.32},
					{cx - rx*0.08, cy - ry*0.72},
				},
				{
					{cx + rx*0.08, cy - ry*0.72},
					{cx + rx*0.66, cy - ry*1.32},
					{cx + rx*0.80, cy - ry*0.35},
				},
			}
			faces = append(faces, catSpec{
				cx: cx, cy: cy, rx: rx, ry: ry,
				head: head, ear: ear, eyeR: eyeR,
				eyes: [2][2]float64{{cx - offX, eyeY}, {cx + offX, eyeY}},
				ears: ears,
			})
		}

		var targets [][2]int
		visible := make([][2]bool, nFaces)
		hidden := 0
		for i := 0; i < nFaces; i++ {
			for e := 0; e < 2; e++ {
				pt := faces[i].eyes[e]
				ok := true
				for j := i + 1; j < nFaces && ok; j++ {
					if !eyeFullyVisible(pt, faces[i].eyeR, faces[j]) {
						ok = false
					}
				}
				visible[i][e] = ok
				if !ok {
					hidden++
					continue
				}
				targets = append(targets, [2]int{
					int(math.Round(pt[0])),
					int(math.Round(pt[1])),
				})
			}
		}

		if len(targets) < 3 || len(targets) > 10 || hidden < 1 {
			continue
		}
		if !anyFacesOverlap(faces) {
			continue
		}
		if !validTargets(targets, hiddenWidth, hiddenHeight) {
			continue
		}

		c := newCanvas(hiddenWidth, hiddenHeight, rgb(0xF4, 0xF1, 0xE8))
		if err := drawCamoBackground(c, true); err != nil {
			return publicStep{}, secretStep{}, err
		}
		eyeDark := rgb(0x1E, 0x1E, 0x28)
		for i, f := range faces {
			for _, ear := range f.ears {
				outline := shade(f.ear, 0.52)
				for k := 0; k < len(ear); k++ {
					a, b := ear[k], ear[(k+1)%len(ear)]
					c.segment(a[0], a[1], b[0], b[1], 3.2, outline)
				}
				c.polygon(ear, f.ear)
			}
			c.ellipse(f.cx, f.cy, f.rx+2.2, f.ry+2.2, shade(f.head, 0.52))
			c.ellipse(f.cx, f.cy, f.rx, f.ry, f.head)
			for e, eye := range f.eyes {
				if !visible[i][e] {
					continue
				}
				c.ellipse(eye[0], eye[1], f.eyeR+1.1, f.eyeR+1.1, rgb(0xFB, 0xFB, 0xFA))
				c.ellipse(eye[0], eye[1], f.eyeR, f.eyeR, eyeDark)
			}
		}
		img, err := pngDataURI(c.image())
		if err != nil {
			return publicStep{}, secretStep{}, err
		}

		pub := publicStep{
			Family: familyHiddenClicks,
			Kind:   "points",
			Prompt: "Click every fully visible eye on the cats.",
			Image:  img,
			Width:  hiddenWidth,
			Height: hiddenHeight,
		}
		sec := secretStep{
			Family:  familyHiddenClicks,
			Targets: targets,
			Width:   hiddenWidth,
			Height:  hiddenHeight,
		}
		return pub, sec, nil
	}
	return publicStep{}, secretStep{}, errors.New("could not generate a valid hidden_clicks layout")
}

func validTargets(targets [][2]int, w, h int) bool {
	seen := make(map[[2]int]bool, len(targets))
	for _, t := range targets {
		if t[0] < 0 || t[0] >= w || t[1] < 0 || t[1] >= h {
			return false
		}
		if seen[t] {
			return false
		}
		seen[t] = true
	}
	return len(targets) >= 3 && len(targets) <= 10
}

func anyFacesOverlap(faces []catSpec) bool {
	for i := 0; i < len(faces); i++ {
		for j := i + 1; j < len(faces); j++ {
			a, b := faces[i], faces[j]
			if insideEllipse(a.cx, a.cy, b.cx, b.cy, b.rx, b.ry) ||
				insideEllipse(b.cx, b.cy, a.cx, a.cy, a.rx, a.ry) {
				return true
			}
			for k := 0; k < 24; k++ {
				ang := 2 * math.Pi * float64(k) / 24
				cos, sin := math.Cos(ang), math.Sin(ang)
				if insideEllipse(a.cx+a.rx*cos, a.cy+a.ry*sin, b.cx, b.cy, b.rx, b.ry) ||
					insideEllipse(b.cx+b.rx*cos, b.cy+b.ry*sin, a.cx, a.cy, a.rx, a.ry) {
					return true
				}
			}
		}
	}
	return false
}

// --- path_trace ---

type bezierPath struct {
	p    [4][2]float64
	col  color.RGBA
	name string
}

func generatePathTrace() (publicStep, secretStep, error) {
	targetColorIdx, err := randIntn(len(tracePalette))
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	targetColor := tracePalette[targetColorIdx]

	selected := make([]int, 0, 4)
	selected = append(selected, targetColorIdx)
	otherIdx := make([]int, 0, len(tracePalette)-1)
	for i := range tracePalette {
		if i != targetColorIdx {
			otherIdx = append(otherIdx, i)
		}
	}
	if err := shuffleSlice(len(otherIdx), func(i, j int) {
		otherIdx[i], otherIdx[j] = otherIdx[j], otherIdx[i]
	}); err != nil {
		return publicStep{}, secretStep{}, err
	}
	selected = append(selected, otherIdx[:3]...)
	if err := shuffleSlice(len(selected), func(i, j int) {
		selected[i], selected[j] = selected[j], selected[i]
	}); err != nil {
		return publicStep{}, secretStep{}, err
	}
	colors := make([]struct {
		name string
		col  color.RGBA
	}, 4)
	targetPath := -1
	for i := 0; i < 4; i++ {
		colors[i] = tracePalette[selected[i]]
		if colors[i].name == targetColor.name {
			targetPath = i
		}
	}
	if targetPath < 0 {
		return publicStep{}, secretStep{}, errors.New("target color path missing")
	}

	startYs := []float64{72, 130, 188, 232}

	for attempt := 0; attempt < 300; attempt++ {
		endYs := []float64{68, 126, 184, 234}
		endXs := []float64{358, 372, 386, 398}
		if err := shuffleSlice(4, func(i, j int) {
			endYs[i], endYs[j] = endYs[j], endYs[i]
		}); err != nil {
			return publicStep{}, secretStep{}, err
		}
		if err := shuffleSlice(4, func(i, j int) {
			endXs[i], endXs[j] = endXs[j], endXs[i]
		}); err != nil {
			return publicStep{}, secretStep{}, err
		}

		paths := make([]bezierPath, 4)
		for i := 0; i < 4; i++ {
			jitter := func(span float64) (float64, error) {
				return randFloat(-span, span)
			}
			x0, err := randFloat(28, 44)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			dy, err := jitter(8)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			y0 := startYs[i] + dy
			dx, err := jitter(2)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			x3 := endXs[i] + dx
			if x3 > 400 {
				x3 = 400
			}
			dy, err = jitter(8)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			y3 := endYs[i] + dy
			x1, err := randFloat(95, 185)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			y1, err := randFloat(50, 258)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			x2, err := randFloat(235, 345)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			y2, err := randFloat(50, 258)
			if err != nil {
				return publicStep{}, secretStep{}, err
			}
			paths[i] = bezierPath{
				p:    [4][2]float64{{x0, y0}, {x1, y1}, {x2, y2}, {x3, y3}},
				col:  colors[i].col,
				name: colors[i].name,
			}
		}

		total, perPath := countCrossings(paths)
		if total < 5 {
			continue
		}
		allCross := true
		for _, n := range perPath {
			if n < 1 {
				allCross = false
				break
			}
		}
		if !allCross {
			continue
		}

		c := newCanvas(pathWidth, pathHeight, rgb(0xF4, 0xF2, 0xEC))
		if err := drawCamoBackground(c, true); err != nil {
			return publicStep{}, secretStep{}, err
		}
		lineHalo := rgb(0xFB, 0xFB, 0xF9)
		for _, p := range paths {
			drawBezier(c, p.p, 13.5, lineHalo, 64)
		}
		for _, p := range paths {
			drawBezier(c, p.p, 8, p.col, 64)
		}
		edgeDark := rgb(0x3E, 0x46, 0x52)
		for _, p := range paths {
			sx, sy := p.p[0][0], p.p[0][1]
			ex, ey := p.p[3][0], p.p[3][1]
			c.ellipse(sx, sy, 16.5, 16.5, lineHalo)
			c.ring(sx, sy, 15, 13.2, edgeDark)
			c.ellipse(sx, sy, 9.5, 9.5, p.col)
			c.ellipse(ex, ey, 15.5, 15.5, lineHalo)
			c.ring(ex, ey, 14.5, 13.0, edgeDark)
			c.ellipse(ex, ey, 12.8, 12.8, rgb(0xFF, 0xFF, 0xFF))
			c.ellipse(ex, ey, 10.5, 10.5, p.col)
		}
		// Matching color swatch near the top center.
		c.ellipse(210, 23, 16, 16, lineHalo)
		c.ellipse(210, 23, 13, 13, edgeDark)
		c.ellipse(210, 23, 10.5, 10.5, targetColor.col)

		img, err := pngDataURI(c.image())
		if err != nil {
			return publicStep{}, secretStep{}, err
		}
		endX := paths[targetPath].p[3][0]
		endY := paths[targetPath].p[3][1]
		target := [2]int{
			int(math.Round(endX)),
			int(math.Round(endY)),
		}

		pub := publicStep{
			Family: familyPathTrace,
			Kind:   "point",
			Prompt: fmt.Sprintf("Use the color swatch at the top. Follow the %s line from the left to its end, then click the dot at the end.", targetColor.name),
			Image:  img,
			Width:  pathWidth,
			Height: pathHeight,
		}
		sec := secretStep{
			Family: familyPathTrace,
			Target: &target,
			Width:  pathWidth,
			Height: pathHeight,
		}
		return pub, sec, nil
	}
	return publicStep{}, secretStep{}, errors.New("could not generate crossing path_trace layout")
}

func bezierPoint(p [4][2]float64, t float64) [2]float64 {
	u := 1 - t
	b0 := u * u * u
	b1 := 3 * u * u * t
	b2 := 3 * u * t * t
	b3 := t * t * t
	return [2]float64{
		b0*p[0][0] + b1*p[1][0] + b2*p[2][0] + b3*p[3][0],
		b0*p[0][1] + b1*p[1][1] + b2*p[2][1] + b3*p[3][1],
	}
}

func sampleBezier(p [4][2]float64, n int) [][2]float64 {
	pts := make([][2]float64, n+1)
	for i := 0; i <= n; i++ {
		pts[i] = bezierPoint(p, float64(i)/float64(n))
	}
	return pts
}

func drawBezier(c *canvas, p [4][2]float64, width float64, col color.RGBA, n int) {
	pts := sampleBezier(p, n)
	for i := 0; i < len(pts)-1; i++ {
		c.segment(pts[i][0], pts[i][1], pts[i+1][0], pts[i+1][1], width, col)
	}
}

func countCrossings(paths []bezierPath) (int, []int) {
	const nSeg = 48
	samples := make([][][2]float64, len(paths))
	for i, p := range paths {
		samples[i] = sampleBezier(p.p, nSeg)
	}
	perPath := make([]int, len(paths))
	total := 0
	for i := 0; i < len(paths); i++ {
		for j := i + 1; j < len(paths); j++ {
			c := 0
			for a := 0; a < nSeg; a++ {
				for b := 0; b < nSeg; b++ {
					if segmentsIntersect(samples[i][a], samples[i][a+1], samples[j][b], samples[j][b+1]) {
						c++
					}
				}
			}
			if c > 0 {
				total += c
				perPath[i] += c
				perPath[j] += c
			}
		}
	}
	return total, perPath
}

func segmentsIntersect(a, b, c, d [2]float64) bool {
	o1 := cross2(b[0]-a[0], b[1]-a[1], c[0]-a[0], c[1]-a[1])
	o2 := cross2(b[0]-a[0], b[1]-a[1], d[0]-a[0], d[1]-a[1])
	o3 := cross2(d[0]-c[0], d[1]-c[1], a[0]-c[0], a[1]-c[1])
	o4 := cross2(d[0]-c[0], d[1]-c[1], b[0]-c[0], b[1]-c[1])
	return ((o1 > 0 && o2 < 0) || (o1 < 0 && o2 > 0)) &&
		((o3 > 0 && o4 < 0) || (o3 < 0 && o4 > 0))
}

func cross2(ax, ay, bx, by float64) float64 {
	return ax*by - ay*bx
}

// --- rotate_match ---

func randomRotationTheta() (int, error) {
	for {
		v, err := randIntn(311)
		if err != nil {
			return 0, err
		}
		theta := 25 + v // 25..335
		r := theta % 45
		if r > 22 {
			r = 45 - r
		}
		if r >= 7 {
			return theta, nil
		}
	}
}

func rotateSubjectScale(theta int) (float64, error) {
	rad := float64(theta) * math.Pi / 180
	factor := math.Abs(math.Cos(rad)) + math.Abs(math.Sin(rad))
	maxS := (float64(rotateHeight)/2 - 4) / (86 * factor)
	if maxS > 1.10 {
		maxS = 1.10
	}
	const highMin = 1.04
	if maxS >= highMin {
		useHigh, err := randIntn(2)
		if err != nil {
			return 0, err
		}
		if useHigh == 0 {
			return randFloat(0.78, 0.96)
		}
		return randFloat(highMin, maxS)
	}
	return randFloat(0.78, 0.96)
}

func generateRotateMatch() (publicStep, secretStep, error) {
	theta, err := randomRotationTheta()
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	subjectScale, err := rotateSubjectScale(theta)
	if err != nil {
		return publicStep{}, secretStep{}, err
	}

	idx := make([]int, len(shapePalette))
	for i := range idx {
		idx[i] = i
	}
	if err := shuffleSlice(len(idx), func(i, j int) {
		idx[i], idx[j] = idx[j], idx[i]
	}); err != nil {
		return publicStep{}, secretStep{}, err
	}
	var cols [8]color.RGBA
	for i := range cols {
		cols[i] = shapePalette[idx[i]]
	}

	const cx, cy = 160.0, 130.0
	c := newCanvas(rotateWidth, rotateHeight, rgb(0xE9, 0xED, 0xF2))
	if err := drawCamoBackground(c, true); err != nil {
		return publicStep{}, secretStep{}, err
	}
	drawRotateTile(c, cx, cy, subjectScale, cols)
	if err := drawRotateDecorations(c, cx, cy, subjectScale, cols); err != nil {
		return publicStep{}, secretStep{}, err
	}

	// The reference is rendered at half resolution with its own independent
	// camouflage background, tile scale and interior decorations so raw pixel
	// and masked tile correlation with the subject fails.
	ref := newCanvas(rotateRefWidth, rotateRefHeight, rgb(0xE9, 0xED, 0xF2))
	if err := drawCamoBackground(ref, true); err != nil {
		return publicStep{}, secretStep{}, err
	}
	drawRotateTile(ref, float64(rotateRefWidth)/2, float64(rotateRefHeight)/2, 0.5, cols)
	if err := drawRotateDecorations(ref, float64(rotateRefWidth)/2, float64(rotateRefHeight)/2, 0.5, cols); err != nil {
		return publicStep{}, secretStep{}, err
	}
	refImg, err := pngDataURI(ref.image())
	if err != nil {
		return publicStep{}, secretStep{}, err
	}
	rotatedHi := rotateImageCW(c.hi, float64(theta))
	subject, err := pngDataURI(downsample(rotatedHi, rotateWidth, rotateHeight))
	if err != nil {
		return publicStep{}, secretStep{}, err
	}

	pub := publicStep{
		Family:    familyRotateMatch,
		Kind:      "rotate",
		Prompt:    "Rotate the pattern until it matches the reference.",
		Reference: refImg,
		Image:     subject,
		Width:     rotateWidth,
		Height:    rotateHeight,
	}
	sec := secretStep{
		Family:    familyRotateMatch,
		Angle:     (360 - theta) % 360,
		Tolerance: int(defaultRotateTolerance),
	}
	return pub, sec, nil
}

// drawRotateTile renders the canonical upright asymmetric tile at scale s
// around (cx, cy), so the reference can use a smaller scale than the subject.
func drawRotateTile(c *canvas, cx, cy, s float64, cols [8]color.RGBA) {
	half := 86 * s
	const borderW = 8.0
	// A single neutral border keeps the tile readable without giving CV
	// solvers four distinct edge colors to resolve the 90-degree quadrant
	// ambiguity; orientation comes from the asymmetric interior pattern.
	border := rgb(0x3A, 0x42, 0x4E)
	c.rect(cx-half, cy-half, cx+half, cy+half, rgb(0xF8, 0xFA, 0xFC))
	c.rect(cx-half, cy-half, cx-half+borderW*s, cy+half, border)
	c.rect(cx+half-borderW*s, cy-half, cx+half, cy+half, border)
	c.rect(cx-half, cy+half-borderW*s, cx+half, cy+half, border)
	c.rect(cx-half, cy-half, cx+half, cy-half+borderW*s, border)

	pt := func(x, y float64) [2]float64 { return [2]float64{cx + x*s, cy + y*s} }
	c.polygon([][2]float64{
		pt(-48, -48),
		pt(-20, -48),
		pt(-20, -4),
		pt(20, -4),
		pt(20, 24),
		pt(-48, 24),
	}, cols[4])
	c.ellipse(cx-2*s, cy-38*s, 12*s, 12*s, cols[5])
	c.rect(cx+32*s, cy-52*s, cx+52*s, cy-32*s, cols[6])
	c.polygon([][2]float64{
		pt(26, 56),
		pt(60, 56),
		pt(44, 26),
	}, cols[7])
}

type rotateBox struct {
	x0, y0, x1, y1 float64
}

func rotateBoxesOverlap(a, b rotateBox) bool {
	return a.x0 < b.x1 && a.x1 > b.x0 && a.y0 < b.y1 && a.y1 > b.y0
}

func mixRGBA(a, b color.RGBA, t float64) color.RGBA {
	ch := func(x, y uint8) uint8 {
		return clampU8(int(math.Round(float64(x)*(1-t) + float64(y)*t)))
	}
	return rgb(ch(a.R, b.R), ch(a.G, b.G), ch(a.B, b.B))
}

// Boxes of the tile's high-contrast orientation cues in canonical tile
// coordinates, padded so interior decorations never cover them.
var rotateCueBoxes = []rotateBox{
	{-52, -52, 24, 28},  // L shape
	{-18, -54, 14, -22}, // circle marker
	{28, -56, 56, -28},  // square marker
	{22, 22, 64, 60},    // triangle marker
}

type rotateDecoration struct {
	kind int // dot, hatch, patch
	x, y float64
	a, b float64 // dot: a=radius; hatch: a=half length, b=width; patch: w, h
	ang  float64
	col  color.RGBA
}

func (d rotateDecoration) box() rotateBox {
	switch d.kind {
	case 0:
		return rotateBox{d.x - d.a, d.y - d.a, d.x + d.a, d.y + d.a}
	case 1:
		co, si := math.Cos(d.ang), math.Sin(d.ang)
		ex := d.a*math.Abs(co) + d.b/2
		ey := d.a*math.Abs(si) + d.b/2
		return rotateBox{d.x - ex, d.y - ey, d.x + ex, d.y + ey}
	default:
		co, si := math.Cos(d.ang), math.Sin(d.ang)
		ex := 0.5 * (d.a*math.Abs(co) + d.b*math.Abs(si))
		ey := 0.5 * (d.a*math.Abs(si) + d.b*math.Abs(co))
		return rotateBox{d.x - ex, d.y - ey, d.x + ex, d.y + ey}
	}
}

// drawRotateDecorations scatters 3-8 subtle low-contrast dots, short hatches
// and small patches across the white tile interior. Each call randomizes
// independently, so the reference and subject textures differ.
func drawRotateDecorations(c *canvas, cx, cy, s float64, cols [8]color.RGBA) error {
	nRange, err := randIntn(6)
	if err != nil {
		return err
	}
	count := 3 + nRange
	placed := make([]rotateBox, 0, count)
	const xMin, xMax, yMin, yMax = -75.0, 75.0, -72.0, 75.0
	for i := 0; i < count; i++ {
		kind, err := randIntn(3)
		if err != nil {
			return err
		}
		var d rotateDecoration
		d.kind = kind
		ok := false
		for tries := 0; tries < 100; tries++ {
			var ex, ey float64
			switch kind {
			case 0:
				d.a, err = randFloat(2.0, 3.6)
				if err != nil {
					return err
				}
				d.b = 0
				d.ang = 0
				ex, ey = d.a, d.a
			case 1:
				d.a, err = randFloat(4.5, 8.5)
				if err != nil {
					return err
				}
				d.b, err = randFloat(1.6, 2.8)
				if err != nil {
					return err
				}
				d.ang, err = randFloat(-1.1, 1.1)
				if err != nil {
					return err
				}
				co, si := math.Cos(d.ang), math.Sin(d.ang)
				ex = d.a*math.Abs(co) + d.b/2
				ey = d.a*math.Abs(si) + d.b/2
			default:
				d.a, err = randFloat(5.0, 10.0)
				if err != nil {
					return err
				}
				d.b, err = randFloat(4.0, 8.0)
				if err != nil {
					return err
				}
				d.ang, err = randFloat(-0.7, 0.7)
				if err != nil {
					return err
				}
				co, si := math.Cos(d.ang), math.Sin(d.ang)
				ex = 0.5 * (d.a*math.Abs(co) + d.b*math.Abs(si))
				ey = 0.5 * (d.a*math.Abs(si) + d.b*math.Abs(co))
			}
			d.x, err = randFloat(xMin+ex, xMax-ex)
			if err != nil {
				return err
			}
			d.y, err = randFloat(yMin+ey, yMax-ey)
			if err != nil {
				return err
			}
			box := d.box()
			clear := true
			for _, cue := range rotateCueBoxes {
				if rotateBoxesOverlap(box, cue) {
					clear = false
					break
				}
			}
			if clear {
				for _, prev := range placed {
					if rotateBoxesOverlap(box, prev) {
						clear = false
						break
					}
				}
			}
			if clear {
				placed = append(placed, box)
				ok = true
				break
			}
		}
		if !ok {
			continue
		}
		baseIdx, err := randIntn(len(cols))
		if err != nil {
			return err
		}
		blend, err := randFloat(0.68, 0.84)
		if err != nil {
			return err
		}
		d.col = mixRGBA(cols[baseIdx], rgb(0xF8, 0xFA, 0xFC), blend)
		switch kind {
		case 0:
			c.ellipse(cx+d.x*s, cy+d.y*s, d.a*s, d.a*s, d.col)
		case 1:
			co, si := math.Cos(d.ang), math.Sin(d.ang)
			x0, y0 := d.x-d.a*co, d.y-d.a*si
			x1, y1 := d.x+d.a*co, d.y+d.a*si
			c.segment(cx+x0*s, cy+y0*s, cx+x1*s, cy+y1*s, math.Max(1.2, d.b*s), d.col)
		default:
			co, si := math.Cos(d.ang), math.Sin(d.ang)
			hw, hh := d.a/2, d.b/2
			pts := [][2]float64{{-hw, -hh}, {hw, -hh}, {hw, hh}, {-hw, hh}}
			for j := range pts {
				lx := d.x + pts[j][0]*co - pts[j][1]*si
				ly := d.y + pts[j][0]*si + pts[j][1]*co
				pts[j] = [2]float64{cx + lx*s, cy + ly*s}
			}
			c.polygon(pts, d.col)
		}
	}
	return nil
}
