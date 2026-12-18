package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSystem keeps a table (the last script) and the sysctls.
type fakeSystem struct {
	table   string // empty: no table
	sysctls map[string]string
	calls   []string
	rules   map[string][]string // by version (-4, -6)
	routes  map[string]bool     // the default route of the table, by version
	// hostRoutes are the answers of ip -j route show table main, by version (F27).
	hostRoutes map[string]string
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

// IP keeps the rules of each version as lines "<pref>:\t<args>" and the routes of the table.
func (f *fakeSystem) IP(_ context.Context, args ...string) (string, error) {
	f.calls = append(f.calls, "ip "+strings.Join(args, " "))
	if f.rules == nil {
		f.rules, f.routes = map[string][]string{}, map[string]bool{}
	}
	fam, rest := args[0], args[1:]
	if rest[0] == "-j" {
		if r, ok := f.hostRoutes[fam]; ok {
			return r, nil
		}
		return "[]", nil
	}
	switch strings.Join(rest[:2], " ") {
	case "rule show":
		return strings.Join(f.rules[fam], "\n"), nil
	case "rule add":
		f.rules[fam] = append(f.rules[fam], rest[3]+":\t"+strings.Join(rest[4:], " ")+" ")
	case "rule del":
		for i, l := range f.rules[fam] {
			if strings.HasPrefix(l, rest[3]+":") {
				f.rules[fam] = append(f.rules[fam][:i:i], f.rules[fam][i+1:]...)
				break
			}
		}
	case "route replace":
		f.routes[fam] = true
	case "route flush":
		f.routes[fam] = false
	}
	return "", nil
}

func (f *fakeSystem) ReadSysctl(path string) (string, error) { return f.sysctls[path], nil }
func (f *fakeSystem) WriteSysctl(path, v string) error       { f.sysctls[path] = v; return nil }

func office(site bool) *File {
	return &File{Dev: "mg0", Overlay: []string{"10.87.0.0/16", "fd00::/64"}, Routes: []Route{
		{Name: "office", CIDRs: []string{"192.168.10.0/24", "fd10::/64"}, SiteConnections: site},
		{Name: "lab", CIDRs: []string{"172.20.0.0/16"}, Routed: true},
	}}
}

// TestScriptWireGuard (plan 58 §3): the NAT of a route also covers the WireGuard ranges; the exit node does not.
func TestScriptWireGuard(t *testing.T) {
	f := office(false)
	f.WireGuard = []string{"10.99.0.0/16", "fd99::/48"}
	s, _, _ := f.Script(nil)
	for _, want := range []string{
		`ip saddr { 10.87.0.0/16, 10.99.0.0/16 } ip daddr { 192.168.10.0/24 } oifname != "mg0" masquerade`,
		`ip6 saddr { fd00::/64, fd99::/48 } ip6 daddr { fd10::/64 } oifname != "mg0" masquerade`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script without %q:\n%s", want, s)
		}
	}
	f.Exit = true
	if s, _, _ = f.Script(nil); strings.Contains(s, "saddr { 10.99.0.0/16 } oifname") ||
		strings.Contains(s, "10.87.0.0/16, 10.99.0.0/16 } oifname") {
		t.Errorf("the exit node masquerades the peers:\n%s", s)
	}
	f.WireGuard = []string{"10.99.0.1/16"}
	if _, err := Parse(f.Marshal()); err == nil {
		t.Error("Parse accepts a range that is not a network address")
	}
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
	// macOS (plan 51 §2): no device name; Nebula takes the next free utunN.
	if _, err := Parse([]byte(`{"routes": []}`)); err != nil {
		t.Errorf("no device name (macOS): %v", err)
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
	// No device name (macOS, plan 51): no call of nft, ip or sysctl.
	noDev := office(false)
	noDev.Dev = ""
	write(noDev)
	if err := k.Step(ctx); err != nil || len(sys.calls) != 0 {
		t.Fatalf("no device name: %v %v", err, sys.calls)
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

// TestScriptOtherForwarding (S-243): when Magrathea turned the forwarding on (the marker), the chain forward drops the
// other forwarded traffic of that IP version: the host does not route between its other interfaces. Without the
// marker (the forwarding was on before), or with ForwardOther (the flag of the host admin), it does not.
func TestScriptOtherForwarding(t *testing.T) {
	const drop4, drop6 = `meta nfproto ipv4 counter drop comment "other forwarding"`,
		`meta nfproto ipv6 counter drop comment "other forwarding"`
	s, _, _ := office(false).Script([]string{"forwarding_v4"})
	if !strings.Contains(s, drop4) || strings.Contains(s, drop6) {
		t.Errorf("only the IPv4 forwarding is of Magrathea: want the drop of IPv4 only:\n%s", s)
	}
	// The drop is the last rule of the chain forward: the traffic of the overlay is decided before it.
	fwd := s[strings.Index(s, "chain forward {"):]
	fwd = fwd[:strings.Index(fwd, "}")]
	if i := strings.Index(fwd, drop4); i < strings.LastIndex(fwd, `oifname "mg0" counter drop`) {
		t.Errorf("the drop is not after the rules of the overlay:\n%s", fwd)
	}
	s, _, _ = office(false).Script([]string{"forwarding_v4", "forwarding_v6"})
	if !strings.Contains(s, drop4) || !strings.Contains(s, drop6) {
		t.Errorf("both forwardings of Magrathea: want both drops:\n%s", s)
	}
	s, _, _ = office(false).Script(nil)
	if strings.Contains(s, "other forwarding") {
		t.Errorf("the forwarding was on before: no drop:\n%s", s)
	}
	f := office(false)
	f.forwardOther = true
	s, _, _ = f.Script([]string{"forwarding_v4", "forwarding_v6"})
	if strings.Contains(s, "other forwarding") {
		t.Errorf("ForwardOther: no drop:\n%s", s)
	}
}

// TestKeeperForwardOther (S-243): the keeper gives its ForwardOther to the script.
func TestKeeperForwardOther(t *testing.T) {
	for _, other := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), FileName)
		if err := os.WriteFile(path, office(false).Marshal(), 0o644); err != nil {
			t.Fatal(err)
		}
		sys := &fakeSystem{sysctls: map[string]string{Forward4: "0", Forward6: "0"}}
		k := &Keeper{Path: path, Sys: sys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), ForwardOther: other}
		if err := k.Step(context.Background()); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(sys.table, "other forwarding"); got == other {
			t.Errorf("ForwardOther %v: the drop in the table %v:\n%s", other, got, sys.table)
		}
	}
}

// TestS256MarkersAfterFlush: the markers of the forwarding that Magrathea turned on survive a flush of the ruleset
// while magrathea nebula does not run (SR-2026-12-10): a new keeper finds them in MarkerPath, sets the drop of S-243
// again, and turns the forwarding off when the routes go.
func TestS256MarkersAfterFlush(t *testing.T) {
	dir := t.TempDir()
	path, markers := filepath.Join(dir, FileName), filepath.Join(dir, MarkerFile)
	if err := os.WriteFile(path, office(false).Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	sys := &fakeSystem{sysctls: map[string]string{Forward4: "0", Forward6: "0"}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	k := &Keeper{Path: path, Sys: sys, Log: log, MarkerPath: markers}
	if err := k.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sys.sysctls[Forward4] != "1" || !strings.Contains(sys.table, "other forwarding") {
		t.Fatalf("the first keeper: forwarding %q, table:\n%s", sys.sysctls[Forward4], sys.table)
	}
	sys.table = "" // nft flush ruleset while no keeper runs; the forwarding stays on
	k2 := &Keeper{Path: path, Sys: sys, Log: log, MarkerPath: markers}
	if err := k2.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sys.table, "other forwarding") {
		t.Errorf("the new keeper: no drop of S-243 after the flush:\n%s", sys.table)
	}
	if err := os.WriteFile(path, (&File{Dev: "mg0", Overlay: []string{"10.87.0.0/16"}}).Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := k2.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sys.sysctls[Forward4] != "0" || sys.sysctls[Forward6] != "0" {
		t.Errorf("no routes: the forwarding stays on: v4 %q v6 %q", sys.sysctls[Forward4], sys.sysctls[Forward6])
	}
	if _, err := os.Stat(markers); !os.IsNotExist(err) {
		t.Errorf("no routes: the marker file stays: %v", err)
	}
}

// TestS264ReleaseWhenRoutingGone: "Forget network" removes routing.json while magrathea nebula runs; the keeper then
// removes the table (the kill switch), the rules of the full tunnel and its status file. Before the fix the kill
// switch stayed until a reboot.
func TestS264ReleaseWhenRoutingGone(t *testing.T) {
	dir := t.TempDir()
	path, status := filepath.Join(dir, FileName), filepath.Join(dir, StatusFile)
	if err := os.WriteFile(path, fullTunnel(true, false).Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	sys := &fakeSystem{sysctls: map[string]string{Forward4: "0", Forward6: "0"}}
	k := &Keeper{Path: path, Sys: sys, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), StatusPath: status,
		MarkerPath: filepath.Join(dir, MarkerFile)}
	if err := k.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sys.table == "" || len(sys.rules["-4"]) == 0 {
		t.Fatalf("the kill switch was not set: table %q, rules %q", sys.table, sys.rules)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := k.Step(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sys.table != "" || len(sys.rules["-4"]) != 0 || len(sys.rules["-6"]) != 0 {
		t.Errorf("after the forget: table %q, rules %q", sys.table, sys.rules)
	}
	if _, err := os.Stat(status); !os.IsNotExist(err) {
		t.Errorf("after the forget: the status file stays: %v", err)
	}
}

// TestS264Release: magrathea gateway release (the uninstall, after magrathea nebula stopped) removes the table, the
// rules of the full tunnel, the forwarding of the marker file, the marker file and the status file.
func TestS264Release(t *testing.T) {
	dir := t.TempDir()
	markers, status := filepath.Join(dir, MarkerFile), filepath.Join(dir, StatusFile)
	for _, f := range []string{markers, status} {
		if err := os.WriteFile(f, []byte("forwarding_v4\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sys := &fakeSystem{table: "table inet magrathea { }", sysctls: map[string]string{Forward4: "1", Forward6: "0"},
		rules: map[string][]string{"-4": {"5209:\tnot fwmark 0x4d47 table 4647 "}}, routes: map[string]bool{}}
	if err := Release(context.Background(), sys, markers, status); err != nil {
		t.Fatal(err)
	}
	if sys.table != "" || len(sys.rules["-4"]) != 0 || sys.sysctls[Forward4] != "0" {
		t.Errorf("table %q, rules %q, forwarding %q", sys.table, sys.rules, sys.sysctls[Forward4])
	}
	for _, f := range []string{markers, status} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s stays: %v", f, err)
		}
	}
	// Again: nothing to do, no error (the uninstall of a host without a table).
	if err := Release(context.Background(), sys, markers, status); err != nil {
		t.Errorf("second release: %v", err)
	}
}

// TestS274ReadStatus: a status older than StatusMaxAge is not current (magrathea nebula writes it each 10 s).
func TestS274ReadStatus(t *testing.T) {
	path := filepath.Join(t.TempDir(), StatusFile)
	now := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		age  time.Duration
		want bool
	}{{10 * time.Second, true}, {10 * time.Minute, false}} {
		b, _ := json.Marshal(Status{Mode: ModeOff, Time: now.Add(-c.age)})
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
		s, current, err := ReadStatus(path, now)
		if err != nil || s.Mode != ModeOff || current != c.want {
			t.Errorf("age %s: %+v current %v (want %v) %v", c.age, s, current, c.want, err)
		}
	}
	if s, _, err := ReadStatus(filepath.Join(t.TempDir(), "none"), now); s != nil || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no file: %+v %v", s, err)
	}
}

// TestS289ReleaseUnreadableMarkers (SR-2026-12-13): a marker file that can not be read (here a directory) is an error
// of the release (it could not turn the forwarding off), not a nil pointer panic of the logger.
func TestS289ReleaseUnreadableMarkers(t *testing.T) {
	dir := t.TempDir()
	markers := filepath.Join(dir, MarkerFile)
	if err := os.Mkdir(markers, 0o700); err != nil {
		t.Fatal(err)
	}
	sys := &fakeSystem{sysctls: map[string]string{Forward4: "0", Forward6: "0"}, rules: map[string][]string{},
		routes: map[string]bool{}}
	if err := Release(context.Background(), sys, markers, ""); err == nil {
		t.Error("no error for an unreadable marker file")
	}
}
