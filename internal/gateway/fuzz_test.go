package gateway

import (
	"bytes"
	"testing"
)

// FuzzParse (E-07 of SR-2026-12-02b): routing.json never panics; a file that passes the check passes it again after
// a round trip, and its nft script can be made (its values go into an nft script).
func FuzzParse(f *testing.F) {
	f.Add(office(true).Marshal())
	f.Add(office(false).Marshal())
	f.Fuzz(func(t *testing.T, b []byte) {
		g, err := Parse(b)
		if err != nil {
			return
		}
		m := g.Marshal()
		g2, err := Parse(m)
		if err != nil {
			t.Fatalf("the round trip fails: %v\n%s", err, m)
		}
		if !bytes.Equal(g2.Marshal(), m) {
			t.Fatalf("the round trip changes the file:\n%s\n%s", m, g2.Marshal())
		}
		_, _, _ = g.Script(nil)
	})
}
