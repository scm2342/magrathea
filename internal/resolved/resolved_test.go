package resolved

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/zone"
)

// TestKeeper: the keeper sets the link DNS once for each dns.json and interface; again after a new interface (a
// restart of Nebula) or a new zone; it reverts once in the mode off; it does nothing without dns.json.
func TestKeeper(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), zone.FileName)
	var calls []string
	fail := false
	idx, idxErr := 5, error(nil)
	k := &Keeper{Path: path, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Exec: func(_ context.Context, args ...string) ([]byte, error) {
			calls = append(calls, strings.Join(args, " "))
			if fail {
				return nil, errors.New("Access denied")
			}
			return nil, nil
		},
		Index: func(string) (int, error) { return idx, idxErr }}
	step := func(want ...string) {
		t.Helper()
		calls = nil
		err := k.Step(ctx)
		if got := strings.Join(calls, "; "); got != strings.Join(want, "; ") {
			t.Fatalf("calls %q, want %q (error %v)", got, want, err)
		}
	}
	write := func(f *zone.File) {
		t.Helper()
		if err := os.WriteFile(path, f.Marshal(), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	step() // no dns.json: nothing
	f := &zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Dev: "mg0", Addresses: []string{"10.87.0.2", "fd00::2"}}
	write(f)
	idxErr = errors.New("no such interface")
	step() // the interface does not exist yet
	idxErr = nil
	step("dns mg0 10.87.0.2 fd00::2", "domain mg0 ~home.internal")
	step() // no change
	f.Records = []zone.Record{{Name: "gitlab.home.internal", Type: "A", Value: "10.87.0.30", TTL: 300}}
	write(f)
	step() // a new view with the same zone and addresses: resolved does not change
	idx = 6
	step("dns mg0 10.87.0.2 fd00::2", "domain mg0 ~home.internal") // a new interface lost the link DNS
	// An error (no polkit rule): the keeper tries again at the next step.
	idx, fail = 7, true
	if err := k.Step(ctx); err == nil || !strings.Contains(err.Error(), "Access denied") {
		t.Fatalf("error %v", err)
	}
	fail = false
	step("dns mg0 10.87.0.2 fd00::2", "domain mg0 ~home.internal")
	write(&zone.File{Mode: zone.ModeOff, Reason: "turned off", Dev: "mg0"})
	step("revert mg0")
	step()
	// A bad file is an error, and nothing runs.
	if err := os.WriteFile(path, []byte(`{"mode":"split","zone":"~.","dev":"mg0","addresses":["10.87.0.2"]}`), 0o640); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if err := k.Step(ctx); err == nil || len(calls) != 0 {
		t.Fatalf("bad dns.json: %v, calls %v", err, calls)
	}
}

func TestCheck(t *testing.T) {
	ctx := context.Background()
	f := &zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Dev: "mg0", Addresses: []string{"10.87.0.2"}}
	status := func(out string, err error) Runner {
		return func(context.Context, ...string) ([]byte, error) { return []byte(out), err }
	}
	if ok, why := Check(ctx, f, status("Link 5 (mg0)\n  DNS Servers: 10.87.0.2\n  DNS Domain: ~home.internal\n", nil)); !ok {
		t.Errorf("set: %s", why)
	}
	if ok, why := Check(ctx, f, status("Link 5 (mg0)\n  Current Scopes: none\n", nil)); ok || !strings.Contains(why, "log of magrathea nebula") {
		t.Errorf("not set: %v %s", ok, why)
	}
	if ok, why := Check(ctx, f, status("", errors.New(`exec: "resolvectl": executable file not found in $PATH`))); ok ||
		!strings.Contains(why, "not installed") {
		t.Errorf("no resolved: %v %s", ok, why)
	}
}
