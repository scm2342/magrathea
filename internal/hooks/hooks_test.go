package hooks

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/gateway"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func status(connected bool, addrs []string, exit string) *localv1.GetStatusResponse {
	st := &localv1.GetStatusResponse{DeviceName: "gw1", NetworkName: "home", NebulaRunning: true,
		Certificates: []*localv1.LocalCertificate{{Kind: "operational", Addresses: addrs, InUse: true},
			{Kind: "bootstrap", Addresses: []string{"10.87.0.99/16"}}},
		Exit: &localv1.LocalExit{Active: exit, KillSwitch: exit != ""}}
	if !connected {
		st.DisconnectedMs = 1
	}
	return st
}

var office = &gateway.File{Dev: "mg0", Overlay: []string{"10.87.0.0/16"}, Routes: []gateway.Route{
	{Name: "office", CIDRs: []string{"192.168.10.0/24"}}, {Name: "lab", CIDRs: []string{"172.20.0.0/16"}, Routed: true}}}

// TestSnapshot: the event has the data for the rules of a host admin (question 442): the interface, the overlay
// addresses of the certificate in use, the exit node in use, the routes of the gateway with NAT or routed.
func TestSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	e := snapshot(status(true, []string{"10.87.0.5/16"}, "home"), office, now)
	if e.Version != Version || e.Device != "gw1" || e.Network != "home" || !e.Connected || e.Interface != "mg0" ||
		!slices.Equal(e.Addresses, []string{"10.87.0.5/16"}) || e.Exit == nil || e.Exit.Name != "home" ||
		!e.Exit.KillSwitch || !e.Time.Equal(now) {
		t.Fatalf("event %+v", e)
	}
	g := e.Gateway
	if g == nil || !slices.Equal(g.Overlay, []string{"10.87.0.0/16"}) || len(g.Routes) != 2 || !g.Routes[0].NAT ||
		g.Routes[1].NAT || g.Routes[1].Name != "lab" || g.ExitNode {
		t.Fatalf("gateway %+v", g)
	}
	if e := snapshot(status(true, []string{"10.87.0.17", "fd00::17"}, ""), nil, now); e.check() != nil {
		t.Errorf("S-247: the addresses of the agent (without a prefix length): %v", e.check())
	}
	st := status(true, nil, "home")
	st.Exit.FirewallMode = gateway.ModeOff
	if e := snapshot(st, nil, now); e.Exit.FirewallMode != gateway.ModeOff || e.check() != nil {
		t.Errorf("S-248: the firewall mode: %+v", e.Exit)
	}
	st.Exit.FirewallMode = "none"
	if e := snapshot(st, nil, now); e.check() == nil {
		t.Error("an unknown firewall mode passed")
	}
	if e := snapshot(status(false, nil, ""), &gateway.File{Dev: "mg0"}, now); e.Connected || e.Exit != nil ||
		e.Gateway != nil || e.Interface != "mg0" {
		t.Errorf("disconnected, no routes: %+v", e)
	}
	if e := snapshot(&localv1.GetStatusResponse{NotJoined: true, NebulaRunning: true}, nil, now); e.Connected {
		t.Errorf("not joined: %+v", e)
	}
}

// TestChanges: the events between two snapshots, in their order: disconnected first, connected last.
func TestChanges(t *testing.T) {
	now := time.Now()
	on := snapshot(status(true, []string{"10.87.0.5/16"}, ""), office, now)
	if got := changes(nil, &on); !slices.Equal(got, []string{EventStart}) {
		t.Errorf("first: %v", got)
	}
	if got := changes(&on, &on); len(got) != 0 {
		t.Errorf("no change: %v", got)
	}
	off := snapshot(status(false, []string{"10.87.0.6/16"}, ""), office, now)
	if got := changes(&on, &off); !slices.Equal(got, []string{EventDisconnected, EventAddresses}) {
		t.Errorf("off: %v", got)
	}
	back := snapshot(status(true, []string{"10.87.0.6/16"}, "home"), &gateway.File{Dev: "mg0", Exit: true,
		Overlay: []string{"10.87.0.0/16"}}, now)
	if got := changes(&off, &back); !slices.Equal(got, []string{EventRoutes, EventExit, EventConnected}) {
		t.Errorf("back: %v", got)
	}
}

// writeHook writes an executable hook.
func writeHook(t *testing.T, dir, name, script string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(script), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// testRunner treats the user of the test as root, and does not check the directories above the test directory.
func testRunner(t *testing.T, dir string) *Runner {
	return &Runner{Dir: dir, Timeout: 5 * time.Second, Log: quiet, rootUID: uint32(os.Getuid()),
		trustAbove: filepath.Dir(dir)}
}

// TestRunner (question 441): each hook of the directory gets the event in argv[1] and the JSON on stdin, in the order
// of the names, with a clean environment; files with other names, files that the group or the others can write, and
// a directory that they can write are not run.
func TestRunner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no hooks on Windows")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "hooks.d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(base, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SECRET_OF_THE_SERVICE", "x")
	script := "#!/bin/sh\necho \"$0 $1 ${MAGRATHEA_HOOK_VERSION} ${SECRET_OF_THE_SERVICE:-clean}\" >> " + out + "/log\ncat > " + out + "/$(basename $0).json\n"
	writeHook(t, dir, "20-second", script, 0o755)
	writeHook(t, dir, "10-first", script, 0o700)
	writeHook(t, dir, "30-group-writable", script, 0o775)
	writeHook(t, dir, "40.bak", script, 0o755) // not a run-parts name
	writeHook(t, dir, "50-not-executable", script, 0o644)
	r := testRunner(t, dir)
	ev := snapshot(status(true, []string{"10.87.0.5/16"}, ""), office, time.Now())
	ev.Event = EventConnected
	r.Run(context.Background(), ev)
	log, err := os.ReadFile(filepath.Join(out, "log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(log)), "\n")
	if len(lines) != 2 || !strings.HasSuffix(lines[0], "10-first connected 1 clean") ||
		!strings.HasSuffix(lines[1], "20-second connected 1 clean") {
		t.Fatalf("the runs: %q", lines)
	}
	b, err := os.ReadFile(filepath.Join(out, "10-first.json"))
	if err != nil {
		t.Fatal(err)
	}
	var got Event
	if err := json.Unmarshal(b, &got); err != nil || got.Event != EventConnected || got.Gateway == nil {
		t.Fatalf("stdin %s: %v", b, err)
	}
	// A directory that the group can write: no hook runs.
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(out, "log")); err != nil {
		t.Fatal(err)
	}
	r.Run(context.Background(), ev)
	if _, err := os.Stat(filepath.Join(out, "log")); !os.IsNotExist(err) {
		t.Error("a hook ran from a directory that the group can write")
	}
}

// TestRunnerOwner: a hook of another owner than root does not run.
func TestRunnerOwner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no hooks on Windows")
	}
	dir := t.TempDir()
	p := writeHook(t, dir, "10-x", "#!/bin/sh\ntouch "+filepath.Join(dir, "ran")+"\n", 0o755)
	r := testRunner(t, dir)
	r.rootUID = uint32(os.Getuid()) + 1
	if err := r.check(p); err == nil || !strings.Contains(err.Error(), "owner") {
		t.Errorf("another owner: %v", err)
	}
	r.Run(context.Background(), Event{Version: Version, Event: EventStart})
	if _, err := os.Stat(filepath.Join(dir, "ran")); !os.IsNotExist(err) {
		t.Error("a hook of another owner ran")
	}
}

// TestRunnerTimeout: a hook that runs too long ends after the timeout, and the next hook still runs.
func TestRunnerTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no hooks on Windows")
	}
	dir := t.TempDir()
	writeHook(t, dir, "10-slow", "#!/bin/sh\nsleep 30\n", 0o755)
	writeHook(t, dir, "20-next", "#!/bin/sh\ntouch "+filepath.Join(dir, "ran")+"\n", 0o755)
	r := testRunner(t, dir)
	r.Timeout = 300 * time.Millisecond
	start := time.Now()
	r.Run(context.Background(), Event{Version: Version, Event: EventStart})
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("the run took %v", d)
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err != nil {
		t.Errorf("the next hook did not run: %v", err)
	}
}

// fakeWatcher answers each WatchStatus with the next status; the hash is its index.
type fakeWatcher struct {
	statuses []*localv1.GetStatusResponse
	n        int
}

func (f *fakeWatcher) WatchStatus(_ context.Context, _ string, _ time.Duration) (*localv1.GetStatusResponse, string, error) {
	st := f.statuses[min(f.n, len(f.statuses)-1)]
	f.n++
	return st, strconv.Itoa(f.n), nil
}

// TestService: the service runs the hooks with start, then with each change; a status without a change runs nothing.
// A new routing.json gives routes-changed.
func TestService(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no hooks on Windows")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "hooks.d")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(base, "events")
	writeHook(t, dir, "10-log", "#!/bin/sh\necho \"$1\" >> "+logFile+"\n", 0o755)
	routing := filepath.Join(base, "routing.json")
	if err := os.WriteFile(routing, (&gateway.File{Dev: "mg0"}).Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	w := &fakeWatcher{statuses: []*localv1.GetStatusResponse{
		status(true, []string{"10.87.0.5/16"}, ""), status(true, []string{"10.87.0.5/16"}, ""),
		status(false, []string{"10.87.0.5/16"}, ""), status(true, []string{"10.87.0.5/16"}, "home")}}
	s := &Service{RoutingPath: routing, Runner: testRunner(t, dir), Log: quiet}
	ctx := context.Background()
	for range 4 {
		if err := s.Step(ctx, w); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(routing, office.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Step(ctx, w); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	want := "start\ndisconnected\nexit-changed\nconnected\nroutes-changed\n"
	if string(b) != want {
		t.Errorf("events %q, want %q", b, want)
	}
}

// TestRunnerLinkedDir (S-245, SR-2026-12-10): for a linked hook directory the checks go up the real path: a real
// parent that the others can write stops all hooks (else its owner could link another directory of root in).
func TestRunnerLinkedDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no hooks on Windows")
	}
	base := t.TempDir()
	loose := filepath.Join(base, "loose")
	if err := os.MkdirAll(filepath.Join(loose, "hooks.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o777); err != nil {
		t.Fatal(err)
	}
	ran := filepath.Join(base, "ran")
	writeHook(t, filepath.Join(loose, "hooks.d"), "10-x", "#!/bin/sh\ntouch "+ran+"\n", 0o755)
	etc := filepath.Join(base, "etc")
	if err := os.Mkdir(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(etc, "hooks.d")
	if err := os.Symlink(filepath.Join(loose, "hooks.d"), link); err != nil {
		t.Fatal(err)
	}
	r := testRunner(t, link)
	r.trustAbove = base
	r.Run(context.Background(), Event{Version: Version, Event: EventStart})
	if _, err := os.Stat(ran); !os.IsNotExist(err) {
		t.Error("a hook ran from a linked directory whose real parent the others can write")
	}
}

// TestServiceRefusesUnsafeStatus (S-247, SR-2026-12-10): the status comes from the agent (an account without
// privileges); a value that is not an address or a name does not go to a hook of root: no hook runs.
func TestServiceRefusesUnsafeStatus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no hooks on Windows")
	}
	for name, st := range map[string]*localv1.GetStatusResponse{
		"an address":   status(true, []string{"10.87.0.5/16 accept; flush ruleset"}, ""),
		"a device":     func() *localv1.GetStatusResponse { s := status(true, nil, ""); s.DeviceName = "gw1\nx"; return s }(),
		"a network":    func() *localv1.GetStatusResponse { s := status(true, nil, ""); s.NetworkName = "home;x"; return s }(),
		"an exit node": status(true, nil, "home $(reboot)"),
	} {
		base := t.TempDir()
		dir := filepath.Join(base, "hooks.d")
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(base, "events")
		writeHook(t, dir, "10-log", "#!/bin/sh\necho \"$1\" >> "+logFile+"\n", 0o755)
		s := &Service{RoutingPath: filepath.Join(base, "none.json"), Runner: testRunner(t, dir), Log: quiet}
		if err := s.Step(context.Background(), &fakeWatcher{statuses: []*localv1.GetStatusResponse{st}}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(logFile); !os.IsNotExist(err) {
			t.Errorf("%s: a hook ran with an unsafe status", name)
		}
	}
}

// TestRoutingLimits (S-247): routing.json of the agent is read only as a regular file of at most 1 MiB, without
// following a link at its own name: a FIFO does not stop the service, a large file does not fill the memory.
func TestRoutingLimits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no hooks on Windows")
	}
	base := t.TempDir()
	big := filepath.Join(base, "big.json")
	if err := os.WriteFile(big, make([]byte, 2<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "link.json")
	good := filepath.Join(base, "good.json")
	if err := os.WriteFile(good, office.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{big, link, mkfifo(t, base)} {
		s := &Service{RoutingPath: p, Log: quiet}
		done := make(chan *gateway.File, 1)
		go func() { done <- s.routing() }()
		select {
		case f := <-done:
			if f != nil {
				t.Errorf("%s: read", p)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the read blocks", p)
		}
	}
	if f := (&Service{RoutingPath: good, Log: quiet}).routing(); f == nil {
		t.Error("a regular file was not read")
	}
}

// TestRunnerLogsSkippedName (S-250, SR-2026-12-10): a file with a name that does not run (for example with a dot) is
// in the log once, so that the host admin sees why it does not run.
func TestRunnerLogsSkippedName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no hooks on Windows")
	}
	dir := t.TempDir()
	writeHook(t, dir, "10-firewall.sh", "#!/bin/sh\n", 0o755)
	var buf strings.Builder
	r := testRunner(t, dir)
	r.Log = slog.New(slog.NewTextHandler(&buf, nil))
	r.Run(context.Background(), Event{Version: Version, Event: EventStart})
	r.Run(context.Background(), Event{Version: Version, Event: EventConnected})
	if n := strings.Count(buf.String(), "10-firewall.sh"); n != 1 {
		t.Errorf("the skipped name in the log %d times:\n%s", n, buf.String())
	}
}
