package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/gateway"
)

// TestPostureHostFirewall (release 0.41, plan 54): the posture has the status of the gateway keeper (the file next to
// the control socket of Nebula) when it is recent and not "managed without warnings"; a change makes the next step
// send the report.
func TestPostureHostFirewall(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1,
		Now: func() time.Time { return now }})
	a.state = &State{DeviceID: "dev_1"}
	write := func(s gateway.Status) {
		b, _ := json.Marshal(s)
		if err := os.WriteFile(filepath.Join(dir, gateway.StatusFile), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if p := a.posture(1); p.GetHostFirewall() != nil {
		t.Errorf("no file: %v", p.GetHostFirewall())
	}
	write(gateway.Status{Mode: gateway.ModeManaged, Time: now})
	if p := a.posture(1); p.GetHostFirewall() != nil {
		t.Errorf("managed without warnings: %v", p.GetHostFirewall())
	}
	a.lastReport.Store(now.UnixMilli())
	write(gateway.Status{Mode: gateway.ModeProtect, Warnings: []string{gateway.WarnForwardingOff}, Time: now})
	a.checkHostFirewall()
	if a.lastReport.Load() != 0 {
		t.Error("a change of the firewall status does not make the next step send the report")
	}
	p := a.posture(1)
	if f := p.GetHostFirewall(); f.GetMode() != gateway.ModeProtect || !slices.Equal(f.GetWarnings(), []string{gateway.WarnForwardingOff}) {
		t.Errorf("protect: %v", f)
	}
	a.lastReport.Store(now.UnixMilli())
	a.checkHostFirewall()
	if a.lastReport.Load() == 0 {
		t.Error("no change, but a report")
	}
	// An old file (magrathea nebula stopped): not reported.
	now = now.Add(3 * time.Minute)
	if p := a.posture(1); p.GetHostFirewall() != nil {
		t.Errorf("an old status: %v", p.GetHostFirewall())
	}
}

// TestExitFallBackStatus (plan 72): the exit node of the fallback comes from a current status file of magrathea nebula,
// or from the platform (Android).
func TestExitFallBackStatus(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	a := &Agent{opt: Options{NebulaRunDir: dir, Now: func() time.Time { return now }}}
	if got := a.exitFallBack(); got != "" {
		t.Errorf("without a file: %q", got)
	}
	write := func(at time.Time) {
		b, err := json.Marshal(gateway.Status{Mode: gateway.ModeManaged, FallBack: "eu-1", Time: at})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, gateway.StatusFile), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	write(now)
	if got := a.exitFallBack(); got != "eu-1" {
		t.Errorf("the fallback: %q", got)
	}
	write(now.Add(-time.Hour))
	if got := a.exitFallBack(); got != "" {
		t.Errorf("an old file: %q", got)
	}
	a.opt.ExitFallBack = func() string { return "us-1" }
	if got := a.exitFallBack(); got != "us-1" {
		t.Errorf("the platform: %q", got)
	}
}
