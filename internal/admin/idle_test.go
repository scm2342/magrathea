package admin

import (
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestIdleNotices (release 0.28, plan 35; the texts of plan 68 §4.5): the refusal of the server nodes, the warning 14 days before the
// confirmation (and not before), and the way to continue for a user device and a service device.
func TestIdleNotices(t *testing.T) {
	now := time.Now()
	st := &localv1.GetStatusResponse{UserDevice: true, RenewalRefused: "idle: no renewal for longer than 30 days"}
	if n := IdleNotices(st, now); len(n) != 1 || !strings.Contains(n[0], "refuse new certificates: idle") ||
		!strings.Contains(n[0], "Log in on this device") {
		t.Errorf("the refusal: %q", n)
	}
	st = &localv1.GetStatusResponse{ConfirmDueMs: now.Add(20 * 24 * time.Hour).UnixMilli()}
	if n := IdleNotices(st, now); len(n) != 0 {
		t.Errorf("a warning 20 days before: %q", n)
	}
	if n := IdleNotices(st, now.Add(7*24*time.Hour)); len(n) != 1 || !strings.Contains(n[0], "Confirmation due on") ||
		!strings.Contains(n[0], "an admin must confirm this device") {
		t.Errorf("the warning of a service device 13 days before: %q", n)
	}
	if n := IdleNotices(&localv1.GetStatusResponse{}, now); len(n) != 0 {
		t.Errorf("no limits: %q", n)
	}
}
