package hostdns

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/zone"
)

// TestUnboundStatus (S-370, SR-2026-12-15b): the keeper of magrathea nebula (root) writes the result of each step into a
// status file, and the agent of OpenBSD and FreeBSD reads it: the agent can not run unbound-control (pledge, unveil),
// so its status said for each zone that the names do not resolve.
func TestUnboundStatus(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dns.json")
	f := split("home.internal", "100.64.0.5")
	if err := os.WriteFile(path, f.Marshal(), 0o644); err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(dir, StatusFile)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	u := &fakeUnbound{zones: map[string]string{}, local: map[string]string{}}
	k := &UnboundKeeper{Path: path, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Control: u.run,
		StatusPath: status, now: func() time.Time { return now }}
	_ = k.step()
	if ok, msg := statusCheck(status, f, now.Add(time.Minute)); !ok || !strings.Contains(msg, "home.internal") {
		t.Errorf("after the add: %v %q", ok, msg)
	}
	// Another zone in dns.json than in the status: not resolved.
	if ok, _ := statusCheck(status, split("other.internal", "100.64.0.5"), now); ok {
		t.Error("the status of another zone")
	}
	// An old status (magrathea nebula does not run).
	if ok, msg := statusCheck(status, f, now.Add(10*time.Minute)); ok || !strings.Contains(msg, "magrathea nebula") {
		t.Errorf("an old status: %v %q", ok, msg)
	}
	// No status file.
	if ok, _ := statusCheck(filepath.Join(dir, "none"), f, now); ok {
		t.Error("no status file")
	}
	// unbound does not answer: the error.
	u.down = true
	u.zones = map[string]string{}
	k.zone = ""
	_ = k.step()
	if ok, msg := statusCheck(status, f, now); ok || !strings.Contains(msg, "unbound") {
		t.Errorf("unbound down: %v %q", ok, msg)
	}
	// The mode full: the other names use the DNS of the system.
	u.down = false
	_ = k.step()
	full := *f
	full.Mode = zone.ModeFull
	if ok, msg := statusCheck(status, &full, now); !ok || !strings.Contains(msg, "no mode full") {
		t.Errorf("full: %v %q", ok, msg)
	}
}
