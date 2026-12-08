package generation

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
)

// TestCompleteLocalAllowList (the field test of 2026-12-08): a device reports to the lighthouses only addresses that
// a peer can use: not the addresses of virtual interfaces (Docker, libvirt, its own Nebula interface), not link-local
// addresses, and not a NAT64 address of a private IPv4 address. Nebula reads the list itself.
func TestCompleteLocalAllowList(t *testing.T) {
	out, err := Complete([]byte("pki: {}\n"), Local{TunDev: "mg0"})
	if err != nil {
		t.Fatal(err)
	}
	c := config.NewC(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := c.LoadString(string(out)); err != nil {
		t.Fatal(err)
	}
	al, err := nebula.NewLocalAllowListFromConfig(c, "lighthouse.local_allow_list")
	if err != nil || al == nil {
		t.Fatalf("the allow list: %v %v\n%s", al, err, out)
	}
	for name, want := range map[string]bool{"eth0": true, "wlp166s0": true, "docker0": false, "br-1a2b3c": false,
		"virbr0": false, "veth12ab": false, "mg0": false} {
		if got := al.AllowName(name); got != want {
			t.Errorf("interface %s: %v", name, got)
		}
	}
	for addr, want := range map[string]bool{"192.168.1.5": true, "203.0.113.7": true, "2001:db8:1f34:d700::1": true,
		"fd77:64b5:d919::1": true, "169.254.10.1": false, "fe80::1": false, "64:ff9b::c0a8:c0fe": false,
		"64:ff9b::a00:1": false, "64:ff9b::cb00:7107": true, "64:ff9b:1::1": false} {
		if got := al.Allow(netip.MustParseAddr(addr)); got != want {
			t.Errorf("address %s: %v", addr, got)
		}
	}
}
