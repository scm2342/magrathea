package agent

import (
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/zone"
)

// TestExitChoice: the modes of question 104 and the selection of the user.
func TestExitChoice(t *testing.T) {
	withExitNodes(t)
	exits := []*apiv1.ExitNodeAddress{{Name: "eu-1", Ip4: "10.87.0.20"}, {Name: "us-1", Ip4: "10.87.0.21"}}
	offer := func(mode string) *apiv1.ExitOffer { return &apiv1.ExitOffer{Mode: mode, ExitNodes: exits} }
	for _, c := range []struct {
		offer     *apiv1.ExitOffer
		selection string
		want      string
	}{
		{nil, "eu-1", ""},
		{offer("off"), "eu-1", ""},
		{&apiv1.ExitOffer{Mode: "required"}, "", ""}, // no usable exit node
		{offer("optional"), "", ""},
		{offer("optional"), "us-1", "us-1"},
		{offer("optional"), "gone", ""},
		{offer("default-on"), "", "eu-1"},
		{offer("default-on"), "off", ""},
		{offer("default-on"), "us-1", "us-1"},
		{offer("required"), "off", "eu-1"}, // the user can not turn it off
		{offer("required"), "us-1", "us-1"},
	} {
		e, reason := exitChoice(c.offer, c.selection)
		if e.GetName() != c.want || (e == nil) == (reason == "") {
			t.Errorf("%v %q: %q (%q), want %q", c.offer, c.selection, e.GetName(), reason, c.want)
		}
	}
}

// TestCompleteExit: the unsafe routes of the server stay; the default routes through the exit node have install
// false; the mark of the Nebula packets.
func TestCompleteExit(t *testing.T) {
	server := []byte("tun:\n  unsafe_routes:\n    - route: 192.168.10.0/24\n      via: 10.87.0.31\n")
	y, err := generation.Complete(server, generation.Local{CA: "/ca", Cert: "/c", Key: "/k", ControlSocket: "/s",
		Exit: &generation.ExitRoute{IP4: "10.87.0.20", IP6: "fd00::20", Mark: 0x4d47}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"route: 192.168.10.0/24", "route: 0.0.0.0/0", "via: 10.87.0.20", "route: ::/0",
		"via: fd00::20", "install: false", "so_mark: 19783"} {
		if !strings.Contains(string(y), want) {
			t.Errorf("no %q in\n%s", want, y)
		}
	}
}

// TestExitDNS (plan 31, question 170): while an exit node is in use, all names go to dns.servers (exit.dns servers,
// the default with servers), so that the local resolver does not see them; keep leaves the DNS; without servers,
// the reason tells it.
func TestExitDNS(t *testing.T) {
	split := func() *zone.File {
		return &zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Addresses: []string{"10.87.0.16"}}
	}
	servers := []string{"10.87.0.53", "10.87.0.16"} // the stub itself is not a server
	for _, c := range []struct {
		name    string
		inUse   bool
		setting string
		servers []string
		mode    string
		reason  string
	}{
		{"no exit node", false, "default", servers, zone.ModeSplit, ""},
		{"default with servers", true, "default", servers, zone.ModeFull, "exit node"},
		{"servers", true, "servers", servers, zone.ModeFull, "exit node"},
		{"keep", true, "keep", servers, zone.ModeSplit, ""},
		{"no servers", true, "default", nil, zone.ModeSplit, "dns.servers has no server"},
	} {
		f := split()
		applyExitDNS(f, c.inUse, c.setting, c.servers)
		if f.Mode != c.mode || (c.reason == "") != (f.Reason == "") || !strings.Contains(f.Reason, c.reason) {
			t.Errorf("%s: mode %s, reason %q", c.name, f.Mode, f.Reason)
		}
		if f.Mode == zone.ModeFull && strings.Join(f.Servers, " ") != "10.87.0.53" {
			t.Errorf("%s: servers %v", c.name, f.Servers)
		}
		// The mode full of the exit node falls back with its routes (magrathea nebula): the file says it.
		if f.ExitFull != (f.Mode == zone.ModeFull) {
			t.Errorf("%s: exit_full %v", c.name, f.ExitFull)
		}
	}
	// The mode full stays full (its own servers).
	full := &zone.File{Mode: zone.ModeFull, Servers: []string{"10.87.0.53"}, Addresses: []string{"10.87.0.16"}}
	applyExitDNS(full, true, "default", servers)
	if full.Mode != zone.ModeFull || len(full.Servers) != 1 || full.ExitFull {
		t.Errorf("full: %+v", full)
	}
}

// TestExitOnMacOS (plan 51, question 405): macOS has no exit node and no kill switch in this release. The device
// uses no exit node, says why in the status, and refuses a selection; the review of the admin warns too.
func TestExitOnMacOS(t *testing.T) {
	old := exitUnsupported
	exitUnsupported = "not on macOS"
	defer func() { exitUnsupported = old }()
	exits := []*apiv1.ExitNodeAddress{{Name: "eu-1", Ip4: "10.87.0.20"}}
	for _, mode := range []string{"optional", "default-on", "required"} {
		o := &apiv1.ExitOffer{Mode: mode, ExitNodes: exits, KillSwitch: mode == "required"}
		if e, reason := exitChoice(o, "eu-1"); e != nil || reason != "not on macOS" {
			t.Errorf("%s: exit %v, reason %q", mode, e, reason)
		}
		if s := exitStatus(&apiv1.ConfigBundle{ExitOffer: o}, ""); s.GetActive() != "" || s.GetReason() != "not on macOS" {
			t.Errorf("%s: status %+v", mode, s)
		}
	}
	if _, reason := exitChoice(&apiv1.ExitOffer{Mode: "off"}, ""); reason != "the exit mode is off" {
		t.Errorf("off: %q", reason)
	}
	a := &Agent{}
	if _, err := a.SetExit("eu-1"); err == nil || !strings.Contains(err.Error(), "not on macOS") {
		t.Errorf("SetExit: %v", err)
	}
}

// withExitNodes runs a test with the exit node logic of the platforms that have it (on macOS it is off, question 405).
func withExitNodes(t *testing.T) {
	t.Helper()
	old := exitUnsupported
	exitUnsupported = ""
	t.Cleanup(func() { exitUnsupported = old })
}
