package hostdns

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/zone"
)

// fakeNRPT is the NRPT of a test.
type fakeNRPT struct {
	rule    *NRPTRule
	sets    int
	flushes int
}

func (f *fakeNRPT) Get() (*NRPTRule, error) { return f.rule, nil }
func (f *fakeNRPT) Set(r NRPTRule) error    { f.rule = &r; f.sets++; return nil }
func (f *fakeNRPT) Delete() error           { f.rule = nil; return nil }
func (f *fakeNRPT) Flush()                  { f.flushes++ }

// TestNRPTKeeper (plan 52 step f): the rule of the zone while the DNS is on and the agent holds the stub port; no
// rule else; no change without a difference; the rule and the status go when Nebula stops.
func TestNRPTKeeper(t *testing.T) {
	dir := t.TempDir()
	path, status := filepath.Join(dir, "dns.json"), filepath.Join(dir, StatusFile)
	write := func(f zone.File) {
		t.Helper()
		if err := os.WriteFile(path, f.Marshal(), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	store := &fakeNRPT{}
	var holdErr error
	k := &NRPTKeeper{Path: path, Store: store, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), StatusPath: status,
		AgentHolds: func(*zone.File) error { return holdErr }, Interval: 10 * time.Millisecond}
	// No dns.json: no rule.
	if err := k.step(); err != nil || store.rule != nil {
		t.Fatalf("no dns.json: %v %v", err, store.rule)
	}
	f := zone.File{Mode: zone.ModeSplit, Zone: "corp.internal", Addresses: []string{"10.87.0.5"}}
	write(f)
	if err := k.step(); err != nil || store.rule == nil || store.rule.Namespace != ".corp.internal" ||
		strings.Join(store.rule.Servers, ",") != "10.87.0.5" {
		t.Fatalf("split: %v %+v", err, store.rule)
	}
	if ok, msg := statusCheck(status, &f, time.Now()); !ok || !strings.Contains(msg, "NRPT") {
		t.Errorf("the status: %v %q", ok, msg)
	}
	// No change: no second write.
	if err := k.step(); err != nil || store.sets != 1 || store.flushes != 1 {
		t.Errorf("a second step changed the rule: sets %d, flushes %d, %v", store.sets, store.flushes, err)
	}
	// Another process holds the stub port: no rule, the error in the status.
	holdErr = errors.New("another process holds the port 53 on 10.87.0.5")
	if err := k.step(); err == nil || store.rule != nil {
		t.Errorf("the agent does not hold the port: %v %+v", err, store.rule)
	}
	if ok, msg := statusCheck(status, &f, time.Now()); ok || !strings.Contains(msg, "another process") {
		t.Errorf("the status without the port: %v %q", ok, msg)
	}
	holdErr = nil
	// A new address: the rule changes.
	f.Addresses = []string{"10.87.0.5", "fd00::5"}
	write(f)
	if err := k.step(); err != nil || store.rule == nil || len(store.rule.Servers) != 2 {
		t.Errorf("two addresses: %v %+v", err, store.rule)
	}
	// The DNS off: no rule.
	write(zone.File{Mode: zone.ModeOff})
	if err := k.step(); err != nil || store.rule != nil {
		t.Errorf("the DNS off: %v %+v", err, store.rule)
	}
	// Run: the rule while it runs, none after the end.
	write(f)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { k.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if r, _ := store.Get(); r != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no rule while the keeper runs")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if store.rule != nil {
		t.Error("the rule stays after the end")
	}
	if _, err := os.Stat(status); !os.IsNotExist(err) {
		t.Errorf("the status stays: %v", err)
	}
}
