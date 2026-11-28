package fsm

import (
	"strings"
	"testing"
)

// TestLostName: the lost node with the name of the new node gets a free, valid name (ADR-0046).
func TestLostName(t *testing.T) {
	long := strings.Repeat("a", 62) + "b"
	for _, c := range []struct {
		taken map[string]bool
		name  string
		want  string
	}{
		{map[string]bool{"n1": true}, "n1", "n1-lost"},
		{map[string]bool{"n1": true, "n1-lost": true}, "n1", "n1-lost2"},
		{map[string]bool{long: true}, long, strings.Repeat("a", 58) + "-lost"},
	} {
		got := lostName(c.taken, c.name)
		if got != c.want || !validName(got) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
