//go:build ignore

// gen_icons draws the mark of mark.svg (navy plate, off-white b, teal dot) as the PNG icons the page serves before
// login: favicon.ico (16, 32 and 48 pixels, PNG inside) and apple-touch-icon.png (180 pixels, the plate to the
// edges: the phone rounds the corners itself). Run from this folder: go run gen_icons.go
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

var (
	navy  = color.NRGBA{0x0D, 0x11, 0x1C, 0xFF}
	white = color.NRGBA{0xF4, 0xF6, 0xFA, 0xFF}
	teal  = color.NRGBA{0x6F, 0xD3, 0xC4, 0xFF}
)

// inside tells which colour the point (x, y) of the 108 x 108 mark has; ok false outside the plate.
func inside(x, y float64, rounded bool) (color.NRGBA, bool) {
	if x < 0 || y < 0 || x > 108 || y > 108 {
		return color.NRGBA{}, false
	}
	if rounded && !inRoundRect(x, y, 0, 0, 108, 108, 24) {
		return color.NRGBA{}, false
	}
	// the stem: x 31..43, y 22..86, rx 6
	if inRoundRect(x, y, 31, 22, 12, 64, 6) {
		return white, true
	}
	d := math.Hypot(x-58, y-64)
	if d <= 6 {
		return teal, true
	}
	// the bowl: a ring of radius 20, 12 wide
	if d >= 14 && d <= 26 {
		return white, true
	}
	return navy, true
}

func inRoundRect(x, y, rx, ry, w, h, r float64) bool {
	if x < rx || y < ry || x > rx+w || y > ry+h {
		return false
	}
	cx := math.Min(math.Max(x, rx+r), rx+w-r)
	cy := math.Min(math.Max(y, ry+r), ry+h-r)
	return math.Hypot(x-cx, y-cy) <= r
}

// draw renders the mark at size x size with 8 x 8 samples per pixel.
func draw(size int, rounded bool) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const n = 8
	scale := 108 / float64(size)
	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var r, g, b, a float64
			for sy := 0; sy < n; sy++ {
				for sx := 0; sx < n; sx++ {
					c, ok := inside((float64(px)+(float64(sx)+0.5)/n)*scale, (float64(py)+(float64(sy)+0.5)/n)*scale, rounded)
					if !ok {
						continue
					}
					r += float64(c.R)
					g += float64(c.G)
					b += float64(c.B)
					a += 255
				}
			}
			if a == 0 {
				continue
			}
			k := a / 255
			img.SetNRGBA(px, py, color.NRGBA{uint8(r/k + 0.5), uint8(g/k + 0.5), uint8(b/k + 0.5), uint8(a/(n*n) + 0.5)})
		}
	}
	return img
}

func encode(img image.Image) []byte {
	var buf bytes.Buffer
	if err := (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&buf, img); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func main() {
	if err := os.WriteFile("apple-touch-icon.png", encode(draw(180, false)), 0o644); err != nil {
		panic(err)
	}
	sizes := []int{16, 32, 48}
	var pngs [][]byte
	for _, s := range sizes {
		pngs = append(pngs, encode(draw(s, true)))
	}
	var ico bytes.Buffer
	binary.Write(&ico, binary.LittleEndian, [3]uint16{0, 1, uint16(len(sizes))})
	offset := 6 + 16*len(sizes)
	for i, s := range sizes {
		binary.Write(&ico, binary.LittleEndian, [4]uint8{uint8(s), uint8(s), 0, 0})
		binary.Write(&ico, binary.LittleEndian, [2]uint16{1, 32})
		binary.Write(&ico, binary.LittleEndian, [2]uint32{uint32(len(pngs[i])), uint32(offset)})
		offset += len(pngs[i])
	}
	for _, p := range pngs {
		ico.Write(p)
	}
	if err := os.WriteFile("favicon.ico", ico.Bytes(), 0o644); err != nil {
		panic(err)
	}
	// the app's catalog icon: the plate to the edges at 192 pixels, as the other catalog icons are
	if len(os.Args) > 1 {
		if err := os.WriteFile(os.Args[1], encode(draw(192, false)), 0o644); err != nil {
			panic(err)
		}
	}
}
