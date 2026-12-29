// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"

	"github.com/ruru-security/ruru/internal/ipc"
)

// IconSizes are the standard Windows notification area DPI sizes (100%, 125%, 150%, 200%).
var IconSizes = []int{16, 20, 24, 32}

type statePalette struct {
	badgeBg   color.RGBA
	border    color.RGBA
	owlBody   color.RGBA
	statusDot color.RGBA
	eyeRing   color.RGBA
	eyeSocket color.RGBA
	iris      color.RGBA
	pupil     color.RGBA
	beak      color.RGBA
	chevron   color.RGBA
}

func paletteForState(st ipc.ProtectionState) statePalette {
	base := statePalette{
		badgeBg:   color.RGBA{R: 0x10, G: 0x20, B: 0x30, A: 0xff},
		eyeRing:   color.RGBA{R: 0xe7, G: 0xee, B: 0xf5, A: 0xff},
		eyeSocket: color.RGBA{R: 0x0d, G: 0x18, B: 0x24, A: 0xff},
		iris:      color.RGBA{R: 0xf5, G: 0x9e, B: 0x0b, A: 0xff},
		pupil:     color.RGBA{R: 0x0b, G: 0x13, B: 0x1e, A: 0xff},
		beak:      color.RGBA{R: 0xfb, G: 0xbf, B: 0x24, A: 0xff},
		chevron:   color.RGBA{R: 0x9a, G: 0xd8, B: 0xe0, A: 0xff},
	}
	switch st {
	case ipc.StateProtected:
		base.border = color.RGBA{R: 0x22, G: 0xc5, B: 0x5e, A: 0xff}    // vivid green
		base.owlBody = color.RGBA{R: 0x1d, G: 0x6f, B: 0x7a, A: 0xff}   // console/public/ruru-owl.svg teal
		base.statusDot = color.RGBA{R: 0x22, G: 0xc5, B: 0x5e, A: 0xff} // green status indicator
	case ipc.StateScanning:
		base.border = color.RGBA{R: 0x3b, G: 0x82, B: 0xf6, A: 0xff}    // vivid blue
		base.owlBody = color.RGBA{R: 0x1e, G: 0x4d, B: 0x7a, A: 0xff}   // blue-tinted owl
		base.statusDot = color.RGBA{R: 0x3b, G: 0x82, B: 0xf6, A: 0xff} // blue status indicator
	default: // StateActionNeeded, StateUnreachable, or legacy risk states
		base.border = color.RGBA{R: 0xef, G: 0x44, B: 0x44, A: 0xff}    // vivid red
		base.owlBody = color.RGBA{R: 0x6e, G: 0x28, B: 0x32, A: 0xff}   // crimson-tinted owl
		base.statusDot = color.RGBA{R: 0xef, G: 0x44, B: 0x44, A: 0xff} // red status indicator
	}
	return base
}

// RenderOwlImage rasterizes the geometric Ruru owl from console/public/ruru-owl.svg
// at size x size pixels using 4x4 supersampling for crisp edges across 16..32 px.
func RenderOwlImage(st ipc.ProtectionState, size int) *image.NRGBA {
	if size < 16 {
		size = 16
	}
	pal := paletteForState(st)
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	const ss = 4
	scale := 64.0 / float64(size)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					x := (float64(px) + (float64(sx)+0.5)/float64(ss)) * scale
					y := (float64(py) + (float64(sy)+0.5)/float64(ss)) * scale
					c := sampleOwlSVG(x, y, pal)
					a := float64(c.A) / 255.0
					rSum += float64(c.R) * a
					gSum += float64(c.G) * a
					bSum += float64(c.B) * a
					aSum += a
				}
			}
			samples := float64(ss * ss)
			if aSum <= 0 {
				continue
			}
			outA := uint8(math.Round((aSum / samples) * 255.0))
			outR := uint8(math.Round(rSum / aSum))
			outG := uint8(math.Round(gSum / aSum))
			outB := uint8(math.Round(bSum / aSum))
			img.SetNRGBA(px, py, color.NRGBA{R: outR, G: outG, B: outB, A: outA})
		}
	}
	return img
}

// RenderOwlPNG encodes the state owl icon at size x size as PNG bytes.
func RenderOwlPNG(st ipc.ProtectionState, size int) ([]byte, error) {
	img := RenderOwlImage(st, size)
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// BuildStateICO builds a standard multi-resolution Windows .ico file containing
// PNG-compressed frames at 16, 20, 24, and 32 pixels for the given protection state.
func BuildStateICO(st ipc.ProtectionState) ([]byte, error) {
	frames := make([][]byte, 0, len(IconSizes))
	for _, sz := range IconSizes {
		b, err := RenderOwlPNG(st, sz)
		if err != nil {
			return nil, err
		}
		frames = append(frames, b)
	}

	var out bytes.Buffer
	// ICONDIR header (6 bytes): reserved=0, type=1 (ICO), count=len(frames).
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(frames))) // #nosec G115 -- len(IconSizes) == 4

	offset := uint32(6 + 16*len(frames)) // #nosec G115 -- small fixed constant
	for i, sz := range IconSizes {
		var w, h byte
		if sz > 0 && sz < 256 {
			w = byte(sz)
			h = byte(sz)
		}
		sizeBytes := uint32(len(frames[i])) // #nosec G115 -- small PNG icon frame
		// ICONDIRENTRY (16 bytes).
		out.WriteByte(w)
		out.WriteByte(h)
		out.WriteByte(0)                                        // color palette count
		out.WriteByte(0)                                        // reserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))  // color planes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32)) // bits per pixel
		_ = binary.Write(&out, binary.LittleEndian, sizeBytes)
		_ = binary.Write(&out, binary.LittleEndian, offset)
		offset += sizeBytes
	}
	for _, f := range frames {
		out.Write(f)
	}
	return out.Bytes(), nil
}

// sampleOwlSVG evaluates the exact layered shapes from console/public/ruru-owl.svg
// at viewBox coordinate (x, y) in [0, 64] x [0, 64].
func sampleOwlSVG(x, y float64, pal statePalette) color.RGBA {
	// Outer rounded rectangle: rect x=3 y=3 width=58 height=58 rx=15, stroke-width=3.
	outerSDF := roundedRectSDF(x, y, 32, 32, 29, 29, 15)
	if outerSDF > 1.8 {
		return color.RGBA{}
	}
	c := pal.badgeBg
	if outerSDF >= -2.2 {
		c = pal.border
	}

	// Owl head + ears polygon matching M13 15 L25 22 L39 22 L51 15 L48 35 C47 46 40 53 32 55 ...
	if pointInOwlHead(x, y) {
		c = pal.owlBody
	}

	// Eyes: left (24, 33), right (40, 33).
	for _, cx := range []float64{24, 40} {
		d := math.Hypot(x-cx, y-33)
		if d <= 9.5 {
			c = pal.eyeRing
		}
		if d <= 7.5 {
			c = pal.eyeSocket
		}
		if d <= 5.0 {
			c = pal.iris
		}
		if d <= 2.4 {
			c = pal.pupil
		}
		if math.Hypot(x-(cx+1.6), y-31.2) <= 1.25 {
			c = color.RGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff}
		}
	}

	// Golden beak diamond: (32,35)-(36.5,41.5)-(32,46)-(27.5,41.5).
	if pointInDiamond(x, y, 32, 40.5, 4.5, 5.5) {
		c = pal.beak
	}

	// Subtle chin chevron: (23,48.5)-(32,52.5)-(41,48.5).
	if distToSegment(x, y, 23, 48.5, 32, 52.5) <= 1.2 || distToSegment(x, y, 32, 52.5, 41, 48.5) <= 1.2 {
		c = pal.chevron
	}

	// High-contrast protection status dot in bottom-right corner for 16px legibility.
	dotDist := math.Hypot(x-52, y-52)
	if dotDist <= 10.5 {
		c = pal.badgeBg
	}
	if dotDist <= 8.0 {
		c = pal.statusDot
	}
	return c
}

func roundedRectSDF(x, y, cx, cy, halfW, halfH, r float64) float64 {
	dx := math.Abs(x-cx) - (halfW - r)
	dy := math.Abs(y-cy) - (halfH - r)
	outside := math.Hypot(math.Max(dx, 0), math.Max(dy, 0))
	inside := math.Min(math.Max(dx, dy), 0)
	return outside + inside - r
}

func pointInOwlHead(x, y float64) bool {
	poly := [][2]float64{
		{13, 15}, {25, 22}, {39, 22}, {51, 15},
		{48, 35}, {45, 45}, {39, 52}, {32, 55},
		{25, 52}, {19, 45}, {16, 35},
	}
	inside := false
	j := len(poly) - 1
	for i := 0; i < len(poly); i++ {
		xi, yi := poly[i][0], poly[i][1]
		xj, yj := poly[j][0], poly[j][1]
		if ((yi > y) != (yj > y)) && (x < (xj-xi)*(y-yi)/(yj-yi)+xi) {
			inside = !inside
		}
		j = i
	}
	return inside
}

func pointInDiamond(x, y, cx, cy, rx, ry float64) bool {
	return math.Abs(x-cx)/rx+math.Abs(y-cy)/ry <= 1.0
}

func distToSegment(px, py, x1, y1, x2, y2 float64) float64 {
	dx, dy := x2-x1, y2-y1
	l2 := dx*dx + dy*dy
	if l2 == 0 {
		return math.Hypot(px-x1, py-y1)
	}
	t := ((px-x1)*dx + (py-y1)*dy) / l2
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	return math.Hypot(px-(x1+t*dx), py-(y1+t*dy))
}
