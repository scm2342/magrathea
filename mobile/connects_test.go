package mobile

import (
	"net/netip"
	"strings"
	"testing"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/connstat"
)

// TestCoreConnects (plan 65 §2): the lines of the handshakes of the Nebula of the core go into the recorder of the
// core, and a new list of the networks of the underlay is a change of the network.
func TestCoreConnects(t *testing.T) {
	c := NewCore(t.TempDir(), newFakePlatform(t))
	peer := []netip.Addr{netip.MustParseAddr("10.42.0.7")}
	sentOn := func(index uint32) {
		c.neb.log.With("vpnAddrs", peer).Info("Handshake message sent",
			"udpAddrs", []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:4242")}, "initiatorIndex", index)
	}
	done := func(index uint32) {
		c.neb.log.Info("Handshake message received", "vpnAddrs", peer, "from", netip.MustParseAddrPort("192.0.2.10:4242"),
			"certName", "nas", "initiatorIndex", index, "durationNs", int64(150e6), "sentCachedPackets", 1, "tries", 2)
	}
	sentOn(1)
	done(1)
	got := c.conns.Snapshot()
	if len(got) != 1 || got[0].Name != "nas" || got[0].DurationMs != 150 || got[0].Tries != 2 ||
		got[0].Cause != connstat.CausePacket {
		t.Fatalf("connects: %+v", got)
	}
	c.SetUnderlayNetworks("192.168.7.0/24")
	sentOn(2)
	done(2)
	if got := c.conns.Snapshot(); got[0].Cause != connstat.CauseNetwork {
		t.Fatalf("after a new underlay: %+v", got[0])
	}
	// R-16: a stop of Nebula (the VPN off, "Forget network", the user switch) deletes the values.
	c.neb.stop()
	if got := c.conns.Snapshot(); len(got) != 0 {
		t.Fatalf("after the stop: %+v", got)
	}
}

// TestConnectLines: the lines of the Network tab of the app come from the status JSON.
func TestConnectLines(t *testing.T) {
	st, err := statusJSON(&localv1.GetStatusResponse{Connects: []*localv1.LocalConnect{
		{TimeMs: 1, Name: "nas", DurationMs: 2300, Path: "relay", Tries: 4},
		{TimeMs: 1, Peer: "10.42.0.9", DurationMs: 80, Path: "direct", Tries: 1, Cause: "network"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Split(ConnectLines(st), "\n")
	// No time in the lines: the app formats it in the time zone of the phone.
	if len(got) != 2 || got[0] != "nas  2.3 s  through a relay  4 tries" ||
		got[1] != "10.42.0.9  0.08 s  direct  1 try, after a network change" {
		t.Fatalf("lines: %q", got)
	}
	if ConnectLines("{}") != "" || ConnectLines("not json") != "" {
		t.Fatal("lines without connects")
	}
}
