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
	w, h int
	hi   *image.RGBA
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

func (c *canvas) image() *image.RGBA {
	return downsample(c.hi, c.w, c.h)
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
