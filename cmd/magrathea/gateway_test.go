package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/gateway"
)

// TestGatewayRules (plan 54 §3): magrathea gateway rules writes the nftables script of the routing.json of the agent,
// in the mode managed or protect; a host without routes is an error.
func TestGatewayRules(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "current"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "current", gateway.FileName)
	f := &gateway.File{Dev: "mg0", Overlay: []string{"10.87.0.0/16"},
		Routes: []gateway.Route{{Name: "office", CIDRs: []string{"192.168.10.0/24"}}}}
	if err := os.WriteFile(path, f.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := commands().exec("magrathea", args, cmdIO{stdout: &out, stderr: &errb})
		return code, out.String(), errb.String()
	}
	code, out, errs := run("gateway", "rules", "-agent-dir", dir, "-format", "nft")
	if code != 0 || !strings.Contains(out, "table inet magrathea_host {") || !strings.Contains(out, "masquerade") {
		t.Fatalf("managed: %d %q %q", code, out, errs)
	}
	code, out, _ = run("gateway", "rules", "-agent-dir", dir, "-mode", "protect", "-format", "nft")
	if code != 0 || strings.Contains(out, "masquerade") {
		t.Fatalf("protect: %d %q", code, out)
	}
	if err := os.WriteFile(path, (&gateway.File{Dev: "mg0"}).Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run("gateway", "rules", "-agent-dir", dir); code != 1 || !strings.Contains(errs, "not a gateway") {
		t.Errorf("no routes: %d %q", code, errs)
	}
	// S-248: a device with the kill switch gets the rules of the kill switch (for the mode off).
	ks := &gateway.File{Dev: "mg0", FullTunnel: &gateway.FullTunnel{Exit: "home", IP4: "10.87.0.1", KillSwitch: true}}
	if err := os.WriteFile(path, ks.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := run("gateway", "rules", "-agent-dir", dir, "-format", "nft"); code != 0 ||
		!strings.Contains(out, "chain output") {
		t.Errorf("the kill switch: %d %q %q", code, out, errs)
	}
}

// TestGatewayRulesPF (plan 57 step e): magrathea gateway rules -format pf writes the pf rules for OpenBSD and FreeBSD
// with the interface of the NAT (-nat-interface); the default format is pf on these systems, else nft.
func TestGatewayRulesPF(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "current"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := &gateway.File{Overlay: []string{"10.87.0.0/16"},
		Routes: []gateway.Route{{Name: "office", CIDRs: []string{"192.168.10.0/24"}}}}
	if err := os.WriteFile(filepath.Join(dir, "current", gateway.FileName), f.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := commands().exec("magrathea", args, cmdIO{stdout: &out, stderr: &errb})
		return code, out.String(), errb.String()
	}
	code, out, errs := run("gateway", "rules", "-agent-dir", dir, "-format", "pf", "-nat-interface", "em1")
	if code != 0 || !strings.Contains(out, `magrathea_nat_if = "em1"`) || !strings.Contains(out, "nat-to ($magrathea_nat_if)") ||
		!strings.Contains(out, "pass in quick on $magrathea_if to <magrathea_routes>") {
		t.Fatalf("pf: %d %q %q", code, out, errs)
	}
	if code, _, errs := run("gateway", "rules", "-agent-dir", dir, "-format", "iptables"); code != 2 ||
		!strings.Contains(errs, "nft or pf") {
		t.Errorf("an unknown format: %d %q", code, errs)
	}
	if code, _, errs := run("gateway", "rules", "-agent-dir", dir, "-format", "pf", "-nat-interface", "em1;"); code != 1 ||
		!strings.Contains(errs, "interface") {
		t.Errorf("a bad interface: %d %q", code, errs)
	}
	want := map[bool]string{true: "pf", false: "nft"}[runtime.GOOS == "openbsd" || runtime.GOOS == "freebsd"]
	if got := rulesFormat(); got != want {
		t.Errorf("the default format %q, want %q", got, want)
	}
}

// TestNatInterfaceOf (S-361, SR-2026-12-15b): the default interface of the NAT. OpenBSD: the group egress. FreeBSD has
// no group egress: the interface of the default route, and an error without one (no rules that match nothing).
func TestNatInterfaceOf(t *testing.T) {
	route := func(out string, err error) func() ([]byte, error) {
		return func() ([]byte, error) { return []byte(out), err }
	}
	if got, err := natInterfaceOf("openbsd", route("", errors.New("no"))); err != nil || got != "egress" {
		t.Errorf("openbsd: %q %v", got, err)
	}
	if got, err := natInterfaceOf("freebsd", route("   route to: default\n  interface: vtnet0\n", nil)); err != nil ||
		got != "vtnet0" {
		t.Errorf("freebsd: %q %v", got, err)
	}
	for _, r := range []func() ([]byte, error){route("", errors.New("route: not in table")), route("route to: default\n", nil)} {
		if got, err := natInterfaceOf("freebsd", r); err == nil || !strings.Contains(err.Error(), "-nat-interface") {
			t.Errorf("freebsd without a default route: %q %v", got, err)
		}
	}
}

// TestRoutingFile (S-363, SR-2026-12-15b): gateway rules reads routing.json of the agent, and on a server node (no
// agent) the file of the Nebula of the node (<server dir>/nebula/current); an explicit -agent-dir has no fallback.
func TestRoutingFile(t *testing.T) {
	agent, server := t.TempDir(), t.TempDir()
	node := filepath.Join(server, "nebula", "current", gateway.FileName)
	if err := os.MkdirAll(filepath.Dir(node), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(node, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := routingFile(agent, false, server); got != node {
		t.Errorf("a server node: %q", got)
	}
	if got := routingFile(agent, true, server); got != filepath.Join(agent, "current", gateway.FileName) {
		t.Errorf("-agent-dir: %q", got)
	}
	dev := filepath.Join(agent, "current", gateway.FileName)
	if err := os.MkdirAll(filepath.Dir(dev), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dev, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := routingFile(agent, false, server); got != dev {
		t.Errorf("a device: %q", got)
	}
}
