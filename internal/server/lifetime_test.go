package server

import (
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/pki"
)

// TestOutageBudget: after a renewal at 1/4 of the lifetime, the operational certificate stays in use for at least
// the outage budget B (plans/08 G4). The agent installs the bootstrap certificate pki.FallbackMargin before the
// expiry; the tunnels to other hosts need the operational certificate until then.
func TestOutageBudget(t *testing.T) {
	for _, b := range []time.Duration{2 * time.Minute, 6 * time.Minute, time.Hour, 24 * time.Hour, 30 * 24 * time.Hour} {
		l := operationalLifetime(b)
		inUse := l - l/4 - pki.FallbackMargin
		if inUse < b {
			t.Errorf("B %v: lifetime %v, in use %v after the renewal, want at least B", b, l, inUse)
		}
		if inUse > b+time.Second {
			t.Errorf("B %v: in use %v after the renewal, want B (a longer lifetime is not necessary)", b, inUse)
		}
	}
}
