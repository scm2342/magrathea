package server

import (
	"testing"
	"time"

	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/reports"
)

// TestWindowsOfTwoVersions (S-486, SR-2026-12-23): reports under two versions of the grant on one day keep one open
// window for each version; nothing closes before the end of the day, and then both close with all their users.
func TestWindowsOfTwoVersions(t *testing.T) {
	var ws openWindows
	day := reports.DayOf(time.UnixMilli(1_800_000_000_000))
	report := func(hash string) *signv1.DeviceReport {
		return &signv1.DeviceReport{VersionHash: []byte(hash), Level: consent.LevelAnonymous,
			PeerKinds: reports.NewHistogram()}
	}
	for i, h := range []string{"v2", "v1", "v2", "v2", "v1", "v2"} {
		if closed := ws.add(day, "doc_1", 3, "usr_"+string(rune('a'+i)), report(h)); len(closed) != 0 {
			t.Fatalf("report %d of %s closed %d windows", i, h, len(closed))
		}
	}
	closed := ws.closeBefore(day + reports.Day.Milliseconds())
	if len(closed) != 2 {
		t.Fatalf("closed %d windows at the end of the day", len(closed))
	}
	users := map[string]int{}
	for _, o := range closed {
		for _, c := range o.w.Close(1).GetClasses() {
			for _, cell := range c.GetCells() {
				users[string(o.w.VersionHash)] += int(cell.GetUsers())
			}
		}
	}
	if users["v2"] != 4 || users["v1"] != 2 {
		t.Errorf("the users of the windows: %v", users)
	}
	// A report of the next day closes the window of the version of the day before.
	ws.add(day, "doc_1", 3, "usr_a", report("v1"))
	if closed := ws.add(day+reports.Day.Milliseconds(), "doc_1", 3, "usr_a", report("v1")); len(closed) != 1 {
		t.Errorf("a new day closed %d windows", len(closed))
	}
}
