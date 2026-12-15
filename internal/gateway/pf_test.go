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

// TestPF (plan 57 step e, question 442): the pf rules of a gateway for the ruleset of the host admin of OpenBSD and
// FreeBSD (an anchor or pf.conf). The interface group magrathea (magrathea nebula puts its device into it); from the
// overlay only to the networks of the routes and the overlay; new connections from the site only with
// site_connections; the NAT only for the routes without -routed, and not in the mode protect. pf expands a negated
// list into one rule for each address (each one passes the others): the rules have no "!".
func TestPF(t *testing.T) {
	s, err := office(true).PF(ModeManaged, "vio0", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`magrathea_if = "magrathea"`,
		`magrathea_nat_if = "vio0"`,
		"table <magrathea_overlay> const { 10.87.0.0/16, fd00::/64 }",
		"table <magrathea_routes> const { 192.168.10.0/24, fd10::/64, 172.20.0.0/16 }",
		"table <magrathea_site> const { 192.168.10.0/24, fd10::/64 }",
		"match out on $magrathea_nat_if inet from <magrathea_overlay> to { 192.168.10.0/24 } nat-to ($magrathea_nat_if)",
		"match out on $magrathea_nat_if inet6 from <magrathea_overlay> to { fd10::/64 } nat-to ($magrathea_nat_if)",
		"pass in quick on $magrathea_if to <magrathea_routes>",
		"pass in quick on $magrathea_if to <magrathea_overlay>",
		"block in quick on $magrathea_if\n",
		"pass out quick on $magrathea_if from self",
		"pass out quick on $magrathea_if from <magrathea_site>",
		"block out quick on $magrathea_if\n",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if strings.Contains(s, "!") || strings.Contains(s, "172.20.0.0/16 } nat-to") {
		t.Errorf("a negation or the NAT of a routed network:\n%s", s)
	}
	// The order: the passes of the overlay before the block.
	if strings.Index(s, "pass in quick on $magrathea_if to <magrathea_routes>") > strings.Index(s, "block in quick on $magrathea_if\n") {
		t.Errorf("the order:\n%s", s)
	}
	// Without site_connections: no table of the site.
	if s, _ := office(false).PF(ModeManaged, "vio0", nil); strings.Contains(s, "magrathea_site") {
		t.Errorf("a site table without site_connections:\n%s", s)
	}
	// protect: no NAT; off gives all rules (as Rules).
	if s, _ := office(true).PF(ModeProtect, "vio0", nil); strings.Contains(s, "nat-to") {
		t.Errorf("protect has the NAT:\n%s", s)
	}
	if s, _ := office(true).PF(ModeOff, "vio0", nil); !strings.Contains(s, "nat-to") {
		t.Errorf("off has no NAT:\n%s", s)
	}
	// An exit node: to its own addresses, to the private networks and to the networks of its interface of the NAT
	// only through the routes; the rest passes, with the NAT of the overlay.
	exit := &File{Overlay: []string{"10.87.0.0/16"}, Exit: true}
	s, err = exit.PF(ModeManaged, "egress", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"block in quick on $magrathea_if to self",
		"block in quick on $magrathea_if to <magrathea_private>",
		"block in quick on $magrathea_if to ($magrathea_nat_if:network)",
		"pass in quick on $magrathea_if\n",
		"match out on $magrathea_nat_if inet from <magrathea_overlay> nat-to ($magrathea_nat_if)",
		"table <magrathea_private> const { 0.0.0.0/8, 10.0.0.0/8,",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("exit: no %q in\n%s", want, s)
		}
	}
	if strings.Index(s, "block in quick on $magrathea_if to self") > strings.Index(s, "pass in quick on $magrathea_if\n") {
		t.Errorf("exit: the order:\n%s", s)
	}
	// The interface goes into a macro: only an interface name or a group.
	for _, bad := range []string{"", "vio0 }", "a\"b", "em0;", "x y"} {
		if _, err := office(false).PF(ModeManaged, bad, nil); err == nil {
			t.Errorf("accepted the interface %q", bad)
		}
	}
	// A kill switch is not in pf (no exit node in use on these systems, question 405).
	ks := office(false)
	ks.FullTunnel = &FullTunnel{Exit: "e", KillSwitch: true}
	if _, err := ks.PF(ModeManaged, "vio0", nil); err == nil {
		t.Error("accepted a kill switch")
	}
}

// TestPFExitLocalNetworks (S-361, SR-2026-12-15b): the pf rules of an exit node block each network of the interfaces of
// the host (F27, as localNetworks of the nft rules), also a public one on an interface that is not the NAT interface
// (a global IPv6 LAN, a DMZ); the routes and the overlay pass before the block. A gateway without an exit node has no
// table of them (it blocks all other input).
func TestPFExitLocalNetworks(t *testing.T) {
	exit := &File{Overlay: []string{"10.87.0.0/16"}, Exit: true}
	local := HostNetworks([]netip.Prefix{
		netip.MustParsePrefix("2001:db8:1::1/64"),
		netip.MustParsePrefix("198.51.100.7/24"),
		netip.MustParsePrefix("10.87.0.5/16"), // the overlay (the Nebula device)
		netip.MustParsePrefix("127.0.0.1/8"),
		netip.MustParsePrefix("fe80::1/64"),
		netip.MustParsePrefix("198.51.100.9/24"),
	}, exit.Overlay)
	if !slices.Equal(local, []string{"198.51.100.0/24", "2001:db8:1::/64"}) {
		t.Fatalf("HostNetworks: %v", local)
	}
	s, err := exit.PF(ModeManaged, "egress", local)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"table <magrathea_local> const { 198.51.100.0/24, 2001:db8:1::/64 }",
		"block in quick on $magrathea_if to <magrathea_local>",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if strings.Index(s, "block in quick on $magrathea_if to <magrathea_local>") > strings.Index(s, "pass in quick on $magrathea_if\n") ||
		strings.Index(s, "pass in quick on $magrathea_if to <magrathea_overlay>") > strings.Index(s, "<magrathea_local>\n") {
		t.Errorf("the order:\n%s", s)
	}
	if s, _ := office(true).PF(ModeManaged, "vio0", local); strings.Contains(s, "magrathea_local") {
		t.Errorf("a gateway without an exit node has the table:\n%s", s)
	}
}

// TestKeeperStatusWithoutDevice (plan 57 step e): on OpenBSD and FreeBSD (no device name in routing.json) the keeper
// changes nothing on the host, and writes the status for the agent: the mode off, and the warning of the forwarding
// when the routes need it and it is off (the sysctls of the system, Keeper.Forwarding).
func TestKeeperStatusWithoutDevice(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	f := office(false)
	f.Dev = ""
	if err := os.WriteFile(path, f.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	statusPath := filepath.Join(dir, StatusFile)
	v4, v6 := false, true
	sys := &fakeSystem{sysctls: map[string]string{}}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	k := &Keeper{Path: path, Sys: sys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), StatusPath: statusPath,
		Mode: ModeOff, Forwarding: func() (bool, bool, error) { return v4, v6, nil }, now: func() time.Time { return now }}
	if err := k.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := readStatus(t, statusPath)
	if s.Mode != ModeOff || !slices.Equal(s.Warnings, []string{WarnForwardingOff}) {
		t.Errorf("forwarding v4 off: %+v", s)
	}
	if len(sys.calls) != 0 || len(sys.sysctls) != 0 {
		t.Errorf("the keeper changed the host: %v %v", sys.calls, sys.sysctls)
	}
	v4 = true
	if err := k.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := readStatus(t, statusPath); len(s.Warnings) != 0 {
		t.Errorf("forwarding on: %+v", s)
	}
	// Without routes: no warning. macOS (no Forwarding): no status.
	f.Routes = nil
	if err := os.WriteFile(path, f.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	v4 = false
	if err := k.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := readStatus(t, statusPath); s.Mode != ModeOff || len(s.Warnings) != 0 {
		t.Errorf("without routes: %+v", s)
	}
	_ = os.Remove(statusPath)
	k.Forwarding = nil
	if err := k.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(statusPath); err == nil {
		t.Error("a status without Forwarding (macOS)")
	}
}
