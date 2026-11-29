package main

import (
	"fmt"
	"strings"

	"rsc.io/qr"
)

// printQR draws the pairing text as a QR code with two modules per character row, light on dark terminals and
// dark on light ones alike (the code has its own white border).
func printQR(text string) {
	code, err := qr.Encode(text, qr.L)
	if err != nil {
		return // the text is printed below the code anyway
	}
	const quiet = 2
	size := code.Size
	dark := func(x, y int) bool {
		x, y = x-quiet, y-quiet
		return x >= 0 && y >= 0 && x < size && y < size && code.Black(x, y)
	}
	total := size + 2*quiet
	var b strings.Builder
	for y := 0; y < total; y += 2 {
		b.WriteString("\x1b[30;47m")
		for x := 0; x < total; x++ {
			top, bottom := dark(x, y), y+1 < total && dark(x, y+1)
			switch {
			case top && bottom:
				b.WriteString("█")
			case top:
				b.WriteString("▀")
			case bottom:
				b.WriteString("▄")
			default:
				b.WriteString(" ")
			}
		}
		b.WriteString("\x1b[0m\n")
	}
	fmt.Print(b.String())
}
