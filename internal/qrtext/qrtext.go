// Package qrtext renders a QR code as text for a terminal: the TUI ("add device", plans/20) and `magrathea
// credential setup` (the TOTP account, plans/13).
package qrtext

import (
	"fmt"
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

// SVG renders the text as a QR code in SVG: dark modules on light, with the quiet zone of 4 modules. The markup is
// made here from the modules; the text is not in it (the web GUI and the landing page of the edge, plan 40 §3.5).
func SVG(text string) (string, error) {
	c, err := qr.Encode(text, qr.L)
	if err != nil {
		return "", err
	}
	const quiet = 4
	n := c.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR code">`, n, n)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n)
	for y := range c.Size {
		for x := range c.Size {
			if c.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}
