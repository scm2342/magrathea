package resolved

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/zone"
)

// fakeResolved is resolvectl with the link state of one interface.
type fakeResolved struct {
	servers, domains []string
	calls            []string // the changes (not status)
	fail             bool
}

func (r *fakeResolved) run(_ context.Context, args ...string) ([]byte, error) {
	if args[0] == "status" {
		out := "Link 4 (" + args[1] + ")\n    Current Scopes: DNS\n"
		if len(r.servers) > 0 {
			out += "       DNS Servers: " + r.servers[0] + "\n"
			for _, s := range r.servers[1:] {
				out += "                    " + s + "\n" // resolvectl continues a list on lines without a label
			}
		}
		if len(r.domains) > 0 {
			out += "        DNS Domain: " + strings.Join(r.domains, " ") + "\n"
		}
		return []byte(out + "     Default Route: no\n"), nil
	}
	r.calls = append(r.calls, strings.Join(args, " "))
	if r.fail {
		return nil, errors.New("Access denied")
	}
	switch args[0] {
	case "dns":
		r.servers = args[2:]
	case "domain":
		r.domains = args[2:]
	case "revert":
		r.servers, r.domains = nil, nil
	}
	return nil, nil
}

// TestKeeper: the keeper sets the link DNS when resolved does not have it: at the start, after a reset by another
// program or a new interface; not for a new record; it reverts once in the mode off; nothing without dns.json.
func TestKeeper(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), zone.FileName)
	r := &fakeResolved{}
	idxErr := error(nil)
	k := &Keeper{Path: path, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Exec: r.run,
		Index: func(string) (int, error) { return 4, idxErr }}
	step := func(want ...string) {
		t.Helper()
		r.calls = nil
		err := k.Step(ctx)
		if got := strings.Join(r.calls, "; "); got != strings.Join(want, "; ") {
			t.Fatalf("calls %q, want %q (error %v)", got, want, err)
		}
	}
	write := func(f *zone.File) {
		t.Helper()
		if err := os.WriteFile(path, f.Marshal(), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	set := []string{"dns mg0 10.87.0.2 fd00::2", "domain mg0 ~home.internal"}
	step() // no dns.json: nothing
	f := &zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Dev: "mg0", Addresses: []string{"10.87.0.2", "fd00::2"}}
	write(f)
	idxErr = errors.New("no such interface")
	step() // the interface does not exist yet
	idxErr = nil
	step(set...)
	step() // resolved has it
	f.Records = []zone.Record{{Name: "gitlab.home.internal", Type: "A", Value: "10.87.0.30", TTL: 300}}
	write(f)
	step()          // a new view with the same zone and addresses
	r.servers = nil // another program (dhcpcd through resolvconf) removed the servers
	step(set...)
	r.servers, r.domains = nil, nil // a new interface
	step(set...)
	// An error (no polkit rule): the keeper tries again at the next step.
	r.servers, r.fail = nil, true
	if err := k.Step(ctx); err == nil || !strings.Contains(err.Error(), "Access denied") {
		t.Fatalf("error %v", err)
	}
	r.fail = false
	step(set...)
	write(&zone.File{Mode: zone.ModeOff, Reason: "turned off", Dev: "mg0"})
	step("revert mg0")
	step()
	// A bad file is an error, and nothing runs.
	if err := os.WriteFile(path, []byte(`{"mode":"split","zone":"~.","dev":"mg0","addresses":["10.87.0.2"]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	r.calls = nil
	if err := k.Step(ctx); err == nil || len(r.calls) != 0 {
		t.Fatalf("bad dns.json: %v, calls %v", err, r.calls)
	}
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	f := &zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Dev: "mg0", Addresses: []string{"10.87.0.1", "fd00::1"}}
	r := &fakeResolved{servers: []string{"10.87.0.1", "fd00::1"}, domains: []string{"~home.internal"}}
	if ok, why := Check(ctx, f, r.run); !ok {
		t.Errorf("set: %s", why)
	}
	// 10.87.0.1 is not 10.87.0.16.
	r.servers = []string{"10.87.0.16", "fd00::1"}
	if ok, why := Check(ctx, f, r.run); ok || !strings.Contains(why, "10.87.0.1 ") {
		t.Errorf("another address: %v %s", ok, why)
	}
	r.servers, r.domains = []string{"10.87.0.1", "fd00::1"}, []string{"~home.internal.example"}
	if ok, why := Check(ctx, f, r.run); ok || !strings.Contains(why, "domain") {
		t.Errorf("another domain: %v %s", ok, why)
	}
	missing := func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New(`exec: "resolvectl": executable file not found in $PATH`)
	}
	if ok, why := Check(ctx, f, missing); ok || !strings.Contains(why, "not installed") {
		t.Errorf("no resolved: %v %s", ok, why)
	}
}

// TestDomainsFull: the mode full adds ~. (all names to the stub resolver), and the search domains (plans/24).
func TestDomainsFull(t *testing.T) {
	f := &zone.File{Mode: zone.ModeFull, Zone: "home.internal", Search: []string{"corp.example"}}
	if got := strings.Join(Domains(f), " "); got != "~home.internal ~. corp.example" {
		t.Errorf("domains: %s", got)
	}
}

// TestNotRunning: the errors of resolvectl when systemd-resolved does not run (osborne1: NixOS without resolved).
func TestNotRunning(t *testing.T) {
	for _, msg := range []string{
		`resolvectl dns mg0 10.87.0.16: exit status 1: Failed to set DNS configuration: Could not activate remote peer 'org.freedesktop.resolve1': activation request failed: unknown unit`,
		`resolvectl status mg0: exit status 1: Failed to connect to service /run/systemd/resolve/io.systemd.Resolve: No such file or directory`,
		`exec: "resolvectl": executable file not found in $PATH`,
	} {
		if !NotRunning(errors.New(msg)) {
			t.Errorf("not detected: %s", msg)
		}
	}
	if NotRunning(errors.New("resolvectl dns mg0: Access denied")) {
		t.Error("a missing permission is not 'does not run'")
	}
	ok, detail := Check(context.Background(), &zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Dev: "mg0",
		Addresses: []string{"10.87.0.16"}}, func(context.Context, ...string) ([]byte, error) {
		return nil, errors.New("resolvectl status mg0: exit status 1: Failed to connect to service /run/systemd/resolve/io.systemd.Resolve")
	})
	if ok || !strings.Contains(detail, "does not run") {
		t.Errorf("Check: %v %q", ok, detail)
	}
}

// TestExitFallback (the field test of 2026-12-08): the mode full of an exit node falls back with the routes: while
// the exit node is not reachable (no kill switch), the link has no ~., so the other names go to the resolver of the
// local network; the tunnel again gives ~. again. The mode full of dns.mode does not fall back.
func TestExitFallback(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), zone.FileName)
	r := &fakeResolved{}
	fellBack := false
	k := &Keeper{Path: path, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Exec: r.run,
		Index: func(string) (int, error) { return 4, nil }, ExitFallback: func() bool { return fellBack }}
	f := &zone.File{Mode: zone.ModeFull, ExitFull: true, Zone: "home.internal", Dev: "mg0",
		Addresses: []string{"10.87.0.1"}, Servers: []string{"1.1.1.1"}}
	if err := os.WriteFile(path, f.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	has := func() bool { return slices.Contains(r.domains, "~.") }
	if err := k.Step(ctx); err != nil || !has() {
		t.Fatalf("the exit node is reachable: %v %q", err, r.domains)
	}
	fellBack = true
	if err := k.Step(ctx); err != nil || has() || !slices.Contains(r.domains, "~home.internal") {
		t.Errorf("the fall back: %v %q", err, r.domains)
	}
	if ok, why := Check(ctx, f, r.run); !ok || !strings.Contains(why, "resolver of the local network") {
		t.Errorf("the status in the fall back: %v %s", ok, why)
	}
	fellBack = false
	if err := k.Step(ctx); err != nil || !has() {
		t.Errorf("the tunnel again: %v %q", err, r.domains)
	}
	// dns.mode full (not of the exit node): ~. stays.
	f.ExitFull = false
	if err := os.WriteFile(path, f.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	fellBack = true
	if err := k.Step(ctx); err != nil || !has() {
		t.Errorf("dns.mode full: %v %q", err, r.domains)
	}
}
