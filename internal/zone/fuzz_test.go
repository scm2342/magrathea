package zone

import (
	"bytes"
	"testing"
)

// FuzzParse (E-07 of SR-2026-12-02b): dns.json never panics; a file that passes the check passes it again after a
// round trip (its values go to resolvectl).
func FuzzParse(f *testing.F) {
	f.Add(view().Marshal())
	f.Add([]byte(`{"mode":"off","reason":"turned off on this device"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		z, err := Parse(b)
		if err != nil {
			return
		}
		m := z.Marshal()
		z2, err := Parse(m)
		if err != nil {
			t.Fatalf("the round trip fails: %v\n%s", err, m)
		}
		if !bytes.Equal(z2.Marshal(), m) {
			t.Fatalf("the round trip changes the file:\n%s\n%s", m, z2.Marshal())
		}
	})
}
