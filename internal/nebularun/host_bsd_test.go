//go:build openbsd || freebsd

package nebularun

import (
	"flag"
	"testing"

	"github.com/scm2342/magrathea/internal/gateway"
)

// TestBSDFirewall (plan 57 step e, question 442): on OpenBSD and FreeBSD the firewall mode of magrathea nebula is off
// (the default); managed and protect stop with a message (pf rules: magrathea gateway rules -format pf). The keeper
// reads the forwarding from the sysctls of the system (also without root).
func TestBSDFirewall(t *testing.T) {
	fs := flag.NewFlagSet("nebula", flag.ContinueOnError)
	Setup(fs, "test")
	if d := fs.Lookup("firewall").DefValue; d != gateway.ModeOff {
		t.Errorf("the default mode %q", d)
	}
	if err := hostMode(gateway.ModeOff); err != nil {
		t.Errorf("off: %v", err)
	}
	for _, m := range []string{gateway.ModeManaged, gateway.ModeProtect} {
		if err := hostMode(m); err == nil {
			t.Errorf("accepted %s", m)
		}
	}
	fwd := hostForwarding()
	if fwd == nil {
		t.Fatal("no forwarding reader")
	}
	if _, _, err := fwd(); err != nil {
		t.Errorf("the forwarding: %v", err)
	}
}
