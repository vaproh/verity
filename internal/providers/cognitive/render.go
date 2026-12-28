package cognitive

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/color"
	"image/png"
	"math"
)

const supersample = 2

func rgb(r, g, b uint8) color.RGBA {
	return color.RGBA{R: r, G: g, B: b, A: 255}
}

func shade(c color.RGBA, f float64) color.RGBA {
	ch := func(v uint8) uint8 {
		x := math.Round(float64(v) * f)
		if x < 0 {
			x = 0
		}
		if x > 255 {
			x = 255
		}
		return uint8(x)
	}
	return color.RGBA{R: ch(c.R), G: ch(c.G), B: ch(c.B), A: 255}
}

// canvas draws in logical coordinates onto a supersample-times larger RGBA
// image, then box-filters back down for antialiased edges.
type canvas struct {
	w, h        int
	hi          *image.RGBA
	transparent bool
}

func newCanvas(w, h int, bg color.RGBA) *canvas {
	hi := image.NewRGBA(image.Rect(0, 0, w*supersample, h*supersample))
	for i := 0; i < len(hi.Pix); i += 4 {
		hi.Pix[i] = bg.R
		hi.Pix[i+1] = bg.G
		hi.Pix[i+2] = bg.B
		hi.Pix[i+3] = 255
	}
	return &canvas{w: w, h: h, hi: hi}
}

func newTransparentCanvas(w, h int) *canvas {
	return &canvas{
		w:           w,
		h:           h,
		hi:          image.NewRGBA(image.Rect(0, 0, w*supersample, h*supersample)),
		transparent: true,
	}
}

func (c *canvas) pixelBounds(minx, miny, maxx, maxy float64) (int, int, int, int) {
	s := float64(supersample)
	x0 := int(math.Floor(minx*s)) - 1
	y0 := int(math.Floor(miny*s)) - 1
	x1 := int(math.Ceil(maxx*s)) + 1
	y1 := int(math.Ceil(maxy*s)) + 1
	maxX := c.w*supersample - 1
	maxY := c.h*supersample - 1
	if x0 < 0 {
		x0 = 0
	}
	if y0 < 0 {
		y0 = 0
	}
	if x1 > maxX {
		x1 = maxX
	}
	if y1 > maxY {
		y1 = maxY
	}
	return x0, y0, x1, y1
}

func (c *canvas) setHi(px, py int, col color.RGBA) {
	i := c.hi.PixOffset(px, py)
	c.hi.Pix[i] = col.R
	c.hi.Pix[i+1] = col.G
	c.hi.Pix[i+2] = col.B
	if c.transparent {
		c.hi.Pix[i+3] = col.A
		return
	}
	c.hi.Pix[i+3] = 255
}

func (c *canvas) ellipse(cx, cy, rx, ry float64, col color.RGBA) {
	if rx <= 0 || ry <= 0 {
		return
	}
	x0, y0, x1, y1 := c.pixelBounds(cx-rx, cy-ry, cx+rx, cy+ry)
	invRx2 := 1 / (rx * rx)
	invRy2 := 1 / (ry * ry)
	s := float64(supersample)
	for py := y0; py <= y1; py++ {
		y := (float64(py)+0.5)/s - cy
		ey := y * y * invRy2
		for px := x0; px <= x1; px++ {
			x := (float64(px)+0.5)/s - cx
			if x*x*invRx2+ey <= 1 {
				c.setHi(px, py, col)
			}
		}
	}
}

func (c *canvas) ring(cx, cy, outer, inner float64, col color.RGBA) {
	if outer <= 0 || inner >= outer {
		return
	}
	x0, y0, x1, y1 := c.pixelBounds(cx-outer, cy-outer, cx+outer, cy+outer)
	out2 := outer * outer
	in2 := inner * inner
	s := float64(supersample)
	for py := y0; py <= y1; py++ {
		y := (float64(py)+0.5)/s - cy
		for px := x0; px <= x1; px++ {
			x := (float64(px)+0.5)/s - cx
			d2 := x*x + y*y
			if d2 <= out2 && d2 >= in2 {
				c.setHi(px, py, col)
			}
		}
	}
}

func (c *canvas) rect(x0, y0, x1, y1 float64, col color.RGBA) {
	if x1 <= x0 || y1 <= y0 {
		return
	}
	px0, py0, px1, py1 := c.pixelBounds(x0, y0, x1, y1)
	s := float64(supersample)
	for py := py0; py <= py1; py++ {
		y := (float64(py) + 0.5) / s
		if y < y0 || y > y1 {
			continue
		}
		for px := px0; px <= px1; px++ {
			x := (float64(px) + 0.5) / s
			if x >= x0 && x <= x1 {
				c.setHi(px, py, col)
			}
		}
	}
}

func (c *canvas) polygon(pts [][2]float64, col color.RGBA) {
	if len(pts) < 3 {
		return
	}
	minX, maxX := pts[0][0], pts[0][0]
	minY, maxY := pts[0][1], pts[0][1]
	for _, p := range pts[1:] {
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
	x0, y0, x1, y1 := c.pixelBounds(minX, minY, maxX, maxY)
	s := float64(supersample)
	for py := y0; py <= y1; py++ {
		y := (float64(py) + 0.5) / s
		for px := x0; px <= x1; px++ {
			x := (float64(px) + 0.5) / s
			if pointInPolygon(x, y, pts) {
				c.setHi(px, py, col)
			}
		}
	}
}

func (c *canvas) segment(x0, y0, x1, y1, width float64, col color.RGBA) {
	if width <= 0 {
		return
	}
	r := width / 2
	px0, py0, px1, py1 := c.pixelBounds(
		math.Min(x0, x1)-r, math.Min(y0, y1)-r,
		math.Max(x0, x1)+r, math.Max(y0, y1)+r,
	)
	dx, dy := x1-x0, y1-y0
	l2 := dx*dx + dy*dy
	r2 := r * r
	s := float64(supersample)
	for py := py0; py <= py1; py++ {
		y := (float64(py) + 0.5) / s
		for px := px0; px <= px1; px++ {
			x := (float64(px) + 0.5) / s
			t := 0.0
			if l2 > 0 {
				t = ((x-x0)*dx + (y-y0)*dy) / l2
				if t < 0 {
					t = 0
				} else if t > 1 {
					t = 1
				}
			}
			qx := x0 + t*dx
			qy := y0 + t*dy
			ux, uy := x-qx, y-qy
			if ux*ux+uy*uy <= r2 {
				c.setHi(px, py, col)
			}
		}
	}
}

func (c *canvas) image() image.Image {
	if c.transparent {
		return downsampleAlphaNRGBA(c.hi, c.w, c.h)
	}
	return downsample(c.hi, c.w, c.h)
}

func downsampleAlphaNRGBA(hi *image.RGBA, w, h int) *image.NRGBA {
	out := image.NewNRGBA(image.Rect(0, 0, w, h))
	n := uint32(supersample * supersample)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var r, g, b, a uint32
			for sy := 0; sy < supersample; sy++ {
				for sx := 0; sx < supersample; sx++ {
					p := hi.PixOffset(x*supersample+sx, y*supersample+sy)
					r += uint32(hi.Pix[p])
					g += uint32(hi.Pix[p+1])
					b += uint32(hi.Pix[p+2])
					a += uint32(hi.Pix[p+3])
				}
			}
			o := out.PixOffset(x, y)
			if a > 0 {
				// hi channels are straight colour on either transparent (0)
				// or opaque pixels, so divide out coverage to stay straight.
				out.Pix[o] = uint8((r*255 + a/2) / a)
				out.Pix[o+1] = uint8((g*255 + a/2) / a)
				out.Pix[o+2] = uint8((b*255 + a/2) / a)
				out.Pix[o+3] = uint8((a + n/2) / n)
			}
		}
	}
	return out
}

func downsample(hi *image.RGBA, w, h int) *image.RGBA {
	out := image.NewRGBA(image.Rect(0, 0, w, h))
	n := uint32(supersample * supersample)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			var r, g, b uint32
			for sy := 0; sy < supersample; sy++ {
				for sx := 0; sx < supersample; sx++ {
					p := hi.PixOffset(x*supersample+sx, y*supersample+sy)
					r += uint32(hi.Pix[p])
					g += uint32(hi.Pix[p+1])
					b += uint32(hi.Pix[p+2])
				}
			}
			o := out.PixOffset(x, y)
			out.Pix[o] = uint8((r + n/2) / n)
			out.Pix[o+1] = uint8((g + n/2) / n)
			out.Pix[o+2] = uint8((b + n/2) / n)
			out.Pix[o+3] = 255
		}
	}
	return out
}

func pngDataURI(img image.Image) (string, error) {
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestSpeed}
	if err := enc.Encode(&buf, img); err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// rotateImageCW rotates src clockwise by degrees in screen coordinates
// (positive angle matches CSS rotate(deg)). It uses inverse bilinear sampling.
func rotateImageCW(src *image.RGBA, degrees float64) *image.RGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	rad := degrees * math.Pi / 180
	cosA, sinA := math.Cos(rad), math.Sin(rad)
	cx, cy := float64(w)/2, float64(h)/2
	for y := 0; y < h; y++ {
		dy := float64(y) + 0.5 - cy
		for x := 0; x < w; x++ {
			dx := float64(x) + 0.5 - cx
			sx := cx + dx*cosA + dy*sinA
			sy := cy - dx*sinA + dy*cosA
			r, g, bl := bilinearPixel(src, sx-0.5, sy-0.5)
			o := dst.PixOffset(x, y)
			dst.Pix[o] = r
			dst.Pix[o+1] = g
			dst.Pix[o+2] = bl
			dst.Pix[o+3] = 255
		}
	}
	return dst
}

func bilinearPixel(img *image.RGBA, u, v float64) (uint8, uint8, uint8) {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	maxU := float64(w - 1)
	maxV := float64(h - 1)
	if u < 0 {
		u = 0
	} else if u > maxU {
		u = maxU
	}
	if v < 0 {
		v = 0
	} else if v > maxV {
		v = maxV
	}
	x0 := int(math.Floor(u))
	y0 := int(math.Floor(v))
	fx := u - float64(x0)
	fy := v - float64(y0)
	x1, y1 := x0+1, y0+1
	if x1 >= w {
		x1 = w - 1
	}
	if y1 >= h {
		y1 = h - 1
	}
	r00, g00, b00 := pixelAt(img, x0, y0)
	r10, g10, b10 := pixelAt(img, x1, y0)
	r01, g01, b01 := pixelAt(img, x0, y1)
	r11, g11, b11 := pixelAt(img, x1, y1)
	w00 := (1 - fx) * (1 - fy)
	w10 := fx * (1 - fy)
	w01 := (1 - fx) * fy
	w11 := fx * fy
	r := r00*w00 + r10*w10 + r01*w01 + r11*w11
	g := g00*w00 + g10*w10 + g01*w01 + g11*w11
	bl := b00*w00 + b10*w10 + b01*w01 + b11*w11
	toU8 := func(v float64) uint8 {
		x := math.Round(v)
		if x < 0 {
			return 0
		}
		if x > 255 {
			return 255
		}
		return uint8(x)
	}
	return toU8(r), toU8(g), toU8(bl)
}

func pixelAt(img *image.RGBA, x, y int) (float64, float64, float64) {
	i := img.PixOffset(x, y)
	return float64(img.Pix[i]), float64(img.Pix[i+1]), float64(img.Pix[i+2])
}

func pointInPolygon(x, y float64, pts [][2]float64) bool {
	inside := false
	j := len(pts) - 1
	for i := 0; i < len(pts); i++ {
		xi, yi := pts[i][0], pts[i][1]
		xj, yj := pts[j][0], pts[j][1]
		if (yi > y) != (yj > y) {
			if x < (xj-xi)*(y-yi)/(yj-yi)+xi {
				inside = !inside
			}
		}
		j = i
	}
	return inside
}

func insideEllipse(x, y, cx, cy, rx, ry float64) bool {
	dx := (x - cx) / rx
	dy := (y - cy) / ry
	return dx*dx+dy*dy <= 1
}

// --- procedural camouflage helpers ---

var darkBgTints = []color.RGBA{
	rgb(0x3E, 0x4A, 0x5C),
	rgb(0x4C, 0x3F, 0x58),
	rgb(0x4E, 0x45, 0x37),
	rgb(0x2F, 0x4E, 0x4A),
	rgb(0x3D, 0x4F, 0x3D),
	rgb(0x3A, 0x47, 0x68),
	rgb(0x5A, 0x3E, 0x45),
}

func clampU8(v int) uint8 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return uint8(v)
}

func jitterColor(base color.RGBA, amount int) (color.RGBA, error) {
	var d [3]int
	for i := range d {
		n, err := randIntn(2*amount + 1)
		if err != nil {
			return color.RGBA{}, err
		}
		d[i] = n - amount
	}
	return rgb(
		clampU8(int(base.R)+d[0]),
		clampU8(int(base.G)+d[1]),
		clampU8(int(base.B)+d[2]),
	), nil
}

func camoPalette(light bool) (color.RGBA, []color.RGBA, []color.RGBA, error) {
	var tint color.RGBA
	if light {
		idx, err := randIntn(len(lightBgTints))
		if err != nil {
			return color.RGBA{}, nil, nil, err
		}
		base, err := jitterColor(lightBgTints[idx], 5)
		if err != nil {
			return color.RGBA{}, nil, nil, err
		}
		tint = base
	} else {
		idx, err := randIntn(len(darkBgTints))
		if err != nil {
			return color.RGBA{}, nil, nil, err
		}
		base, err := jitterColor(darkBgTints[idx], 7)
		if err != nil {
			return color.RGBA{}, nil, nil, err
		}
		tint = base
	}
	nPal, err := randIntn(3)
	if err != nil {
		return color.RGBA{}, nil, nil, err
	}
	nPal += 4 // 4..6 mosaic colours
	pal := make([]color.RGBA, 0, nPal+1)
	pal = append(pal, tint)
	for i := 0; i < nPal; i++ {
		f := 1.0
		if light {
			f, err = randFloat(0.88, 1.03)
		} else {
			f, err = randFloat(0.70, 1.70)
		}
		if err != nil {
			return color.RGBA{}, nil, nil, err
		}
		c, err := jitterColor(shade(tint, f), 9)
		if err != nil {
			return color.RGBA{}, nil, nil, err
		}
		pal = append(pal, c)
	}
	accents := make([]color.RGBA, 0, 3)
	for i := 0; i < 3; i++ {
		f := 1.0
		if light {
			f, err = randFloat(0.72, 0.86)
		} else {
			f, err = randFloat(0.60, 1.85)
		}
		if err != nil {
			return color.RGBA{}, nil, nil, err
		}
		c, err := jitterColor(shade(tint, f), 10)
		if err != nil {
			return color.RGBA{}, nil, nil, err
		}
		accents = append(accents, c)
	}
	return tint, pal, accents, nil
}

// drawCamoBackground paints a randomized busy mosaic with low-contrast
// geometric noise and subtle speckle dots. The light theme stays near-white
// and low-contrast so vivid foreground targets remain legible; the dark theme
// is a medium-dark abstract scene for slider_fit.
func drawCamoBackground(c *canvas, light bool) error {
	_, _, err := drawCamoBackgroundPalette(c, light)
	return err
}

// drawCamoBackgroundPalette paints the camouflage background and returns the
// chosen background tint and mosaic palette for matching foreground styling.
func drawCamoBackgroundPalette(c *canvas, light bool) (color.RGBA, []color.RGBA, error) {
	tint, pal, accents, err := camoPalette(light)
	if err != nil {
		return color.RGBA{}, nil, err
	}
	variant, err := randIntn(4)
	if err != nil {
		return color.RGBA{}, nil, err
	}
	cellRange, err := randIntn(18)
	if err != nil {
		return color.RGBA{}, nil, err
	}
	cell := 18 + cellRange // 18..35 logical px
	seedA, err := randIntn(97)
	if err != nil {
		return color.RGBA{}, nil, err
	}
	seedB, err := randIntn(len(pal))
	if err != nil {
		return color.RGBA{}, nil, err
	}
	seedC, err := randIntn(29)
	if err != nil {
		return color.RGBA{}, nil, err
	}
	hi := c.hi
	w, h := c.w, c.h
	for y := 0; y < h; y++ {
		cy := y / cell
		for x := 0; x < w; x++ {
			cx := x / cell
			var col color.RGBA
			switch variant {
			case 0: // mosaic patches
				col = pal[(cx*7+cy*13+seedA)%len(pal)]
			case 1: // checker
				if (cx+cy)%2 == 0 {
					col = pal[seedB%len(pal)]
				} else {
					col = pal[(seedB+1+seedC)%len(pal)]
				}
				if (cx*3+cy*5+seedA)%19 == 0 {
					col = accents[(cx+cy+seedC)%len(accents)]
				}
			case 2: // coarse blocks with occasional inset accents
				idx := ((cx/2)*5 + (cy/2)*11 + seedA) % len(pal)
				col = pal[idx]
				if cx%2 == 1 && cy%2 == 1 && ((cx+cy)/2+seedC)%5 == 0 {
					col = accents[(cx+seedC)%len(accents)]
				}
			default: // diagonal stripes
				col = pal[((x+y)/(cell/2)+seedA)%len(pal)]
			}
			for dy := 0; dy < supersample; dy++ {
				row := (y*supersample+dy)*hi.Stride + x*supersample*4
				for dx := 0; dx < supersample; dx++ {
					o := row + dx*4
					hi.Pix[o] = col.R
					hi.Pix[o+1] = col.G
					hi.Pix[o+2] = col.B
					hi.Pix[o+3] = 255
				}
			}
		}
	}

	// Low-contrast geometric noise: rings, blocks and stripe clusters.
	nNoise, err := randIntn(4)
	if err != nil {
		return color.RGBA{}, nil, err
	}
	for i := 0; i < nNoise+4; i++ {
		kind, err := randIntn(3)
		if err != nil {
			return color.RGBA{}, nil, err
		}
		col := accents[i%len(accents)]
		switch kind {
		case 0:
			cx, err := randFloat(15, float64(w)-15)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			cy, err := randFloat(15, float64(h)-15)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			outer, err := randFloat(20, 62)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			inner, err := randFloat(outer*0.62, outer*0.88)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			c.ring(cx, cy, outer, inner, col)
		case 1:
			bw, err := randFloat(22, 86)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			bh, err := randFloat(14, 54)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			x0, err := randFloat(0, math.Max(1, float64(w)-bw))
			if err != nil {
				return color.RGBA{}, nil, err
			}
			y0, err := randFloat(0, math.Max(1, float64(h)-bh))
			if err != nil {
				return color.RGBA{}, nil, err
			}
			c.rect(x0, y0, x0+bw, y0+bh, col)
		default:
			horizontal, err := randIntn(2)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			n, err := randIntn(4)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			spacing, err := randFloat(7, 15)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			width, err := randFloat(2.5, 5)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			bx, err := randFloat(8, float64(w)-8)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			by, err := randFloat(8, float64(h)-8)
			if err != nil {
				return color.RGBA{}, nil, err
			}
			for j := 0; j <= n; j++ {
				off := float64(j) * spacing
				if horizontal == 0 {
					y := by + off
					if y >= float64(h)-2 {
						continue
					}
					x0, err := randFloat(0, float64(w)*0.35)
					if err != nil {
						return color.RGBA{}, nil, err
					}
					x1, err := randFloat(float64(w)*0.65, float64(w))
					if err != nil {
						return color.RGBA{}, nil, err
					}
					c.segment(x0, y, x1, y, width, col)
				} else {
					x := bx + off
					if x >= float64(w)-2 {
						continue
					}
					y0, err := randFloat(0, float64(h)*0.35)
					if err != nil {
						return color.RGBA{}, nil, err
					}
					y1, err := randFloat(float64(h)*0.65, float64(h))
					if err != nil {
						return color.RGBA{}, nil, err
					}
					c.segment(x, y0, x, y1, width, col)
				}
			}
		}
	}

	// Subtle speckle dots, tiny and low-contrast so they never read as
	// countable puzzle shapes.
	nSpeck, err := randIntn(60)
	if err != nil {
		return color.RGBA{}, nil, err
	}
	for i := 0; i < nSpeck+80; i++ {
		x, err := randFloat(0, float64(w))
		if err != nil {
			return color.RGBA{}, nil, err
		}
		y, err := randFloat(0, float64(h))
		if err != nil {
			return color.RGBA{}, nil, err
		}
		r, err := randFloat(0.7, 1.8)
		if err != nil {
			return color.RGBA{}, nil, err
		}
		idx, err := randIntn(len(accents) + 1)
		if err != nil {
			return color.RGBA{}, nil, err
		}
		col := accents[0]
		if idx >= len(accents) {
			col = pal[(i+seedB)%len(pal)]
		} else {
			col = accents[idx]
		}
		c.ellipse(x, y, r, r, col)
	}
	return tint, pal, nil
}
