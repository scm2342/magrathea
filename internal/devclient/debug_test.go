package devclient

import (
	"math"
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestDebugNotices3 (plan 65 §5): a session of an admin without an end says so (not a time in the year 292277026);
// under a grant without the end by the user the notice names the withdrawal, not debug off; the end of the grant gives
// a notice 14 days before it.
func TestDebugNotices3(t *testing.T) {
	now := time.Date(2027, 3, 1, 10, 0, 0, 0, time.Local)
	ms := now.UnixMilli()
	st := &localv1.GetStatusResponse{DebugAdminUntilMs: math.MaxInt64, DebugAdminNoUserEnd: true, DebugAdminStartMs: ms}
	got := strings.Join(DebugNotices(st, now), "\n")
	if !strings.Contains(got, "without an end") || !strings.Contains(got, "magrathea debug grant withdraw") ||
		strings.Contains(got, "debug off") || strings.Contains(got, "292277026") {
		t.Fatalf("the notice of a session without an end: %q", got)
	}
	st = &localv1.GetStatusResponse{DebugAdminUntilMs: now.Add(30 * time.Hour).UnixMilli()}
	got = strings.Join(DebugNotices(st, now), "\n")
	if !strings.Contains(got, "until 2027-03-02 16:00") || !strings.Contains(got, "magrathea debug off ends it") {
		t.Fatalf("the notice of a session of more than a day: %q", got)
	}
	st = &localv1.GetStatusResponse{DebugGrantEndMs: now.Add(10 * 24 * time.Hour).UnixMilli()}
	if got := strings.Join(DebugNotices(st, now), "\n"); !strings.Contains(got, "the debug grant of this device ends on 2027-03-11") {
		t.Fatalf("the notice of the end of the grant: %q", got)
	}
	st.DebugGrantEndMs = now.Add(20 * 24 * time.Hour).UnixMilli()
	if got := DebugNotices(st, now); len(got) != 0 {
		t.Fatalf("a notice 20 days before the end: %q", got)
	}
	if DebugEnd(math.MaxInt64) != "no end" || DebugEnd(ms) != now.Format("2006-01-02 15:04") {
		t.Fatalf("DebugEnd: %q %q", DebugEnd(math.MaxInt64), DebugEnd(ms))
	}
	// The day of a long session: a new notice each day (the tray and the app).
	if DebugDay(ms, now) != 0 || DebugDay(ms, now.Add(25*time.Hour)) != 1 {
		t.Fatal("DebugDay")
	}
	l := &signv1.DebugGrant{NoSessionEnd: true, NoUserEnd: true}
	if w := GrantLimitWords(l); !strings.Contains(w, "without an end") || !strings.Contains(w, "only the withdrawal") {
		t.Fatalf("the words of the limits: %q", w)
	}
	l = &signv1.DebugGrant{MaxSessionMs: 2 * 3600_000, PauseMs: 24 * 3600_000}
	if w := GrantLimitWords(l); !strings.Contains(w, "at most 2 hours") || !strings.Contains(w, "a pause of 1 day") {
		t.Fatalf("the words of the limits: %q", w)
	}
}
