package mobile

import (
	"net/netip"
	"testing"

	"github.com/slackhq/nebula"
)

// TestHostmapTunnels: a dual-stack peer is in the hostmap once for each overlay address: one tunnel (the peers of
// Android showed it twice, found by the emulator test of the design of release 0.26).
func TestHostmapTunnels(t *testing.T) {
	v4, v6 := netip.MustParseAddr("10.87.0.1"), netip.MustParseAddr("fd00::1")
	h := nebula.ControlHostInfo{VpnAddrs: []netip.Addr{v4, v6}, LocalIndex: 7, CurrentRemote: netip.MustParseAddrPort("192.0.2.1:4242")}
	other := nebula.ControlHostInfo{VpnAddrs: []netip.Addr{netip.MustParseAddr("10.87.0.9")}, LocalIndex: 8,
		CurrentRelaysToMe: []netip.Addr{v4}}
	got := hostmapTunnels([]nebula.ControlHostInfo{h, h, other})
	if len(got) != 2 || got[0].Path() != "direct" || got[1].Path() != "relay" || len(got[0].VpnAddrs) != 2 {
		t.Fatalf("%+v", got)
	}
}
