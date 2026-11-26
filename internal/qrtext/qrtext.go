// Package qrtext renders a QR code as text for a terminal: the TUI ("add device", plans/20) and `magrathea
// credential setup` (the TOTP account, plans/13).
package qrtext

import (
	"strings"

	"rsc.io/qr"
)

// Lines renders the text as a QR code with half blocks: each character is two modules on top of each other. The
// light modules are full blocks, as with `qrencode -t UTF8`: the code is correct on a dark terminal background.
func Lines(text string) ([]string, error) {
	c, err := qr.Encode(text, qr.L)
	if err != nil {
		return nil, err
	}
	const quiet = 2
	light := func(x, y int) bool { return !c.Black(x, y) } // outside the code: light (the quiet zone)
	var out []string
	for y := -quiet; y < c.Size+quiet; y += 2 {
		var b strings.Builder
		for x := -quiet; x < c.Size+quiet; x++ {
			top, bottom := light(x, y), y+1 < c.Size+quiet && light(x, y+1)
			switch {
			case top && bottom:
				b.WriteRune('█')
			case top:
				b.WriteRune('▀')
			case bottom:
				b.WriteRune('▄')
			default:
				b.WriteRune(' ')
			}
		}
		out = append(out, b.String())
	}
	return out, nil
}
