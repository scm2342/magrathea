package nebulacfg

import (
	"bytes"
	"testing"
)

// FuzzParse (E-07 of SR-2026-12-02b): the Nebula configuration of a server never panics; a configuration that
// passes the check passes it again after a round trip.
func FuzzParse(f *testing.F) {
	f.Add([]byte(base))
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := Parse(b)
		if err != nil {
			return
		}
		m, err := c.Marshal()
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		c2, err := Parse(m)
		if err != nil {
			t.Fatalf("the round trip fails: %v\n%s", err, m)
		}
		m2, err := c2.Marshal()
		if err != nil || !bytes.Equal(m, m2) {
			t.Fatalf("the round trip changes the configuration: %v\n%s\n%s", err, m, m2)
		}
	})
}
