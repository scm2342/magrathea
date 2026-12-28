package gateway

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeTunnels struct {
	up       bool
	connects int
}

func (t *fakeTunnels) Up(netip.Addr) bool { return t.up }
func (t *fakeTunnels) Connect(netip.Addr) { t.connects++ }

func fullTunnel(kill, block bool) *File {
	return &File{Dev: "mg0", Overlay: []string{"10.87.0.0/16"},
		FullTunnel: &FullTunnel{Exit: "eu-1", IP4: "10.87.0.20", IP6: "fd00::20", KillSwitch: kill, BlockLocalNetwork: block}}
}

// TestFullTunnel: the rules of the spike for both versions; the mark rule is installed last and removed first;
// block_local_network sends the private networks into the tunnel; the kill switch is an output chain.
func TestFullTunnel(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), FileName)
	sys := &fakeSystem{sysctls: map[string]string{Forward4: "0", Forward6: "0"}}
	tun := &fakeTunnels{up: true}
	k := &Keeper{Path: path, StatusPath: filepath.Join(t.TempDir(), StatusFile), Sys: sys, Tunnels: tun, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	write := func(f *File) {
		if err := os.WriteFile(path, f.Marshal(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(fullTunnel(false, true))
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	for _, fam := range []string{"-4", "-6"} {
		r := sys.rules[fam]
		if len(r) == 0 || !strings.HasPrefix(r[len(r)-1], "5209:\tnot fwmark 0x4d47 table 4647") || !sys.routes[fam] {
			t.Errorf("%s rules %q routes %v", fam, r, sys.routes)
		}
	}
	if !slices.ContainsFunc(sys.rules["-4"], func(l string) bool { return strings.Contains(l, "to 192.168.0.0/16 ") }) {
		t.Errorf("block_local_network: %q", sys.rules["-4"])
	}
	if sys.table != "" || sys.sysctls[Forward4] != "0" {
		t.Errorf("a device without kill switch, routes or exit node has a table or forwarding: %q %v", sys.table, sys.sysctls)
	}
	// A second step changes nothing.
	n := len(sys.rules["-4"])
	if err := k.Step(ctx); err != nil || len(sys.rules["-4"]) != n {
		t.Errorf("second step: %v %q", err, sys.rules["-4"])
	}

	// Without the kill switch: the exit node is not reachable for longer than fallbackAfter: the rules go.
	tun.up = false
	if err := k.Step(ctx); err != nil || len(sys.rules["-4"]) != n {
		t.Fatalf("at once after the loss: %v %q", err, sys.rules["-4"])
	}
	if k.FallBack() {
		t.Error("the fall back at once after the loss")
	}
	k.downSince = time.Now().Add(-fallbackAfter - time.Second)
	sys.calls = nil
	if err := k.Step(ctx); err != nil || len(sys.rules["-4"]) != 0 || len(sys.rules["-6"]) != 0 || sys.routes["-4"] {
		t.Fatalf("fallback: %v %q %v", err, sys.rules, sys.routes)
	}
	// The DNS of the exit node falls back too (the field test of 2026-12-08): the keeper reports it.
	if !k.FallBack() {
		t.Error("no fall back reported")
	}
	// Plan 72: the status file for the agent names the exit node.
	if s, _, err := ReadStatus(k.StatusPath, time.Now()); err != nil || s.FallBack != "eu-1" {
		t.Errorf("the status in the fallback: %+v %v", s, err)
	}
	if first := slices.IndexFunc(sys.calls, func(c string) bool { return strings.Contains(c, "rule del pref") }); first < 0 ||
		!strings.HasSuffix(sys.calls[first], "pref 5209") {
		t.Errorf("the mark rule is not removed first: %q", sys.calls)
	}
	if tun.connects == 0 {
		t.Error("no new tunnel to the exit node")
	}
	tun.up = true
	if err := k.Step(ctx); err != nil || len(sys.rules["-4"]) != n {
		t.Errorf("back: %v %q", err, sys.rules["-4"])
	}
	if k.FallBack() {
		t.Error("the fall back stays with the tunnel")
	}
	if s, _, err := ReadStatus(k.StatusPath, time.Now()); err != nil || s.FallBack != "" {
		t.Errorf("the status after the fallback: %+v %v", s, err)
	}

	// The kill switch: an output chain; the rules stay without a tunnel.
	write(fullTunnel(true, false))
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"chain output", "meta mark 0x4d47 accept", `oifname "mg0" accept`, "ip daddr { 0.0.0.0/8, 10.0.0.0/8",
		"counter drop"} {
		if !strings.Contains(sys.table, want) {
			t.Errorf("kill switch without %q:\n%s", want, sys.table)
		}
	}
	// S-290 (SR-2026-12-13): only the DHCP clients (their source ports need a privilege), not UDP to these ports of
	// each destination.
	for _, want := range []string{"udp sport 68 udp dport 67 accept", "udp sport 546 udp dport 547 accept"} {
		if !strings.Contains(sys.table, want) {
			t.Errorf("kill switch without %q:\n%s", want, sys.table)
		}
	}
	if strings.Contains(sys.table, "udp dport { 67, 68, 546, 547 }") {
		t.Errorf("the kill switch accepts UDP to the DHCP ports of each destination:\n%s", sys.table)
	}
	if strings.Contains(sys.table, "chain forward") || slices.ContainsFunc(sys.rules["-4"], func(l string) bool { return strings.HasPrefix(l, "5207:") }) {
		t.Errorf("forward chain or block rules: %s %q", sys.table, sys.rules["-4"])
	}
	tun.up = false
	k.downSince = time.Now().Add(-time.Hour)
	if err := k.Step(ctx); err != nil || len(sys.rules["-4"]) == 0 {
		t.Errorf("kill switch: rules gone without a tunnel: %v %q", err, sys.rules["-4"])
	}
	if k.FallBack() {
		t.Error("a fall back with the kill switch")
	}

	// No exit node any more: rules and table gone.
	write(&File{Dev: "mg0"})
	if err := k.Step(ctx); err != nil || len(sys.rules["-4"]) != 0 || sys.table != "" {
		t.Errorf("off: %v %q %q", err, sys.rules, sys.table)
	}
}

// TestExcluded: the networks of routes.excluded get a rule to the main table before the tunnel, for their version.
func TestExcluded(t *testing.T) {
	r := rules("-4", false, []string{"203.0.113.0/24", "2001:db8::/32"})
	if len(r) != 3 || r[0].pref != prefExcluded || strings.Join(r[0].args, " ") != "to 203.0.113.0/24 table main" {
		t.Errorf("-4: %+v", r)
	}
	if r := rules("-6", false, []string{"203.0.113.0/24", "2001:db8::/32"}); r[0].args[1] != "2001:db8::/32" {
		t.Errorf("-6: %+v", r)
	}
	if _, err := Parse([]byte(`{"dev":"mg0","full_tunnel":{"exit":"eu","ip4":"10.87.0.2","excluded":["1.2.3.4/8"]}}`)); err == nil {
		t.Error("an excluded network that is not canonical")
	}
}
