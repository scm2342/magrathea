package gateway

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSystem keeps a table (the last script) and the sysctls.
type fakeSystem struct {
	table   string // empty: no table
	sysctls map[string]string
	calls   []string
}

func (f *fakeSystem) Nft(_ context.Context, stdin string, args ...string) (string, error) {
	cmd := strings.Join(args, " ")
	f.calls = append(f.calls, cmd)
	switch cmd {
	case "list table inet magrathea":
		if f.table == "" {
			return "Error: No such file or directory", os.ErrNotExist
		}
		return f.table, nil
	case "delete table inet magrathea":
		f.table = ""
		return "", nil
	case "-f -":
		_, body, _ := strings.Cut(stdin, "delete table inet magrathea\n")
		f.table = body
		return "", nil
	}
	return "", os.ErrInvalid
}

func (f *fakeSystem) ReadSysctl(path string) (string, error) { return f.sysctls[path], nil }
func (f *fakeSystem) WriteSysctl(path, v string) error       { f.sysctls[path] = v; return nil }

func office(site bool) *File {
	return &File{Dev: "mg0", Overlay: []string{"10.87.0.0/16", "fd00::/64"}, Routes: []Route{
		{Name: "office", CIDRs: []string{"192.168.10.0/24", "fd10::/64"}, SiteConnections: site},
		{Name: "lab", CIDRs: []string{"172.20.0.0/16"}, Routed: true},
	}}
}

func TestScript(t *testing.T) {
	s, v4, v6 := office(false).Script([]string{"forwarding_v4"})
	if !v4 || !v6 {
		t.Errorf("v4 %v v6 %v", v4, v6)
	}
	for _, want := range []string{
		"table inet magrathea\ndelete table inet magrathea\ntable inet magrathea {",
		"ct state established,related accept",
		`iifname "mg0" ip daddr { 192.168.10.0/24, 172.20.0.0/16 } accept`,
		`iifname "mg0" ip6 daddr { fd10::/64 } accept`,
		`iifname "mg0" counter drop`,
		`oifname "mg0" counter drop`,
		// NAT only for the route without -routed
		`ip saddr { 10.87.0.0/16 } ip daddr { 192.168.10.0/24 } oifname != "mg0" masquerade`,
		`ip6 saddr { fd00::/64 } ip6 daddr { fd10::/64 } oifname != "mg0" masquerade`,
		"chain forwarding_v4 {",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script without %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "oifname \"mg0\" ip saddr") {
		t.Errorf("site connections without the setting:\n%s", s)
	}
	s, _, _ = office(true).Script(nil)
	if !strings.Contains(s, `oifname "mg0" ip saddr { 192.168.10.0/24 } accept`) ||
		strings.Index(s, `oifname "mg0" ip saddr`) > strings.Index(s, `oifname "mg0" counter drop`) {
		t.Errorf("site connections not before the block:\n%s", s)
	}
}

// TestScriptExit: an exit node forwards to all but its private networks; a route on the same host permits a
// private network before the block. Forwarding for both IP versions.
func TestScriptExit(t *testing.T) {
	f := &File{Dev: "mg0", Overlay: []string{"10.87.0.0/16", "fd00::/64"}, Exit: true,
		Routes: []Route{{Name: "lan", CIDRs: []string{"192.168.50.0/24"}}}}
	s, v4, v6 := f.Script(nil)
	if !v4 || !v6 {
		t.Errorf("v4 %v v6 %v", v4, v6)
	}
	order := []string{
		`iifname "mg0" ip daddr { 192.168.50.0/24 } accept`,
		`iifname "mg0" ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } counter drop`,
		`iifname "mg0" ip6 daddr { ::/3, 4000::/2, 8000::/1 } counter drop`,
		`iifname "mg0" accept`,
		`oifname "mg0" counter drop`,
		`ip saddr { 10.87.0.0/16 } oifname != "mg0" masquerade`,
		`ip6 saddr { fd00::/64 } oifname != "mg0" masquerade`,
	}
	last := -1
	for _, want := range order {
		i := strings.Index(s, want)
		if i < 0 || i < last {
			t.Fatalf("script without %q (or in the wrong order):\n%s", want, s)
		}
		last = i
	}
	if strings.Count(s, "masquerade") != 2 {
		t.Errorf("more NAT rules than the two of the exit node:\n%s", s)
	}
}

func TestParse(t *testing.T) {
	for name, text := range map[string]string{
		"dev":     `{"dev": "mg0; drop", "routes": []}`,
		"name":    `{"dev": "mg0", "routes": [{"name": "Office", "cidrs": ["10.1.0.0/24"]}]}`,
		"cidr":    `{"dev": "mg0", "routes": [{"name": "office", "cidrs": ["10.1.0.0/24 } accept"]}]}`,
		"masked":  `{"dev": "mg0", "routes": [{"name": "office", "cidrs": ["10.1.0.1/24"]}]}`,
		"empty":   `{"dev": "mg0", "routes": [{"name": "office", "cidrs": []}]}`,
		"overlay": `{"dev": "mg0", "overlay": ["x"]}`,
		"unknown": `{"dev": "mg0", "other": 1}`,
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	f, err := Parse(office(true).Marshal())
	if err != nil || len(f.Routes) != 2 || !f.Routes[0].SiteConnections {
		t.Errorf("round trip: %+v %v", f, err)
	}
}

// TestKeeper: the table and the forwarding follow routing.json. Magrathea turns forwarding off again only when it
// turned it on; a table that another program removed is set again.
func TestKeeper(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), FileName)
	sys := &fakeSystem{sysctls: map[string]string{Forward4: "0", Forward6: "1"}}
	k := &Keeper{Path: path, Sys: sys, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	write := func(f *File) {
		if err := os.WriteFile(path, f.Marshal(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// No file: nothing.
	if err := k.Step(ctx); err != nil || len(sys.calls) != 0 {
		t.Fatalf("no file: %v %v", err, sys.calls)
	}
	write(office(false))
	if err := k.Step(ctx); err != nil {
		t.Fatal(err)
	}
	if sys.sysctls[Forward4] != "1" || !strings.Contains(sys.table, "chain forwarding_v4") ||
		strings.Contains(sys.table, "chain forwarding_v6") {
		t.Fatalf("after the routes: %v\n%s", sys.sysctls, sys.table)
	}
	// No change: only the check.
	sys.calls = nil
	if err := k.Step(ctx); err != nil || len(sys.calls) != 1 {
		t.Errorf("second step: %v %v", err, sys.calls)
	}
	// Another program removed the table.
	sys.table = ""
	if err := k.Step(ctx); err != nil || !strings.Contains(sys.table, "chain forwarding_v4") {
		t.Errorf("table not set again: %v\n%s", err, sys.table)
	}
	// Only IPv6 routes: IPv4 forwarding off again.
	write(&File{Dev: "mg0", Routes: []Route{{Name: "v6", CIDRs: []string{"fd10::/64"}}}})
	if err := k.Step(ctx); err != nil || sys.sysctls[Forward4] != "0" || strings.Contains(sys.table, "forwarding_v4") {
		t.Errorf("v6 only: %v %v\n%s", err, sys.sysctls, sys.table)
	}
	// No routes: the table goes; IPv6 forwarding stays on (it was on before Magrathea).
	write(&File{Dev: "mg0"})
	if err := k.Step(ctx); err != nil || sys.table != "" || sys.sysctls[Forward6] != "1" {
		t.Errorf("no routes: %v %v %q", err, sys.sysctls, sys.table)
	}
}
