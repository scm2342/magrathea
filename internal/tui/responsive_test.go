package tui

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// TestLocalStatusWithoutServerNode (plan 67 B4, TUI-10, DOCS-FLOWS-04, R1): when no server node answers, the
// section THIS DEVICE shows the local status at once; a tick and the key r start no second server refresh while one
// runs (TUI-11, R4).
func TestLocalStatusWithoutServerNode(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, whoBlock: make(chan struct{})}
	t.Cleanup(func() { close(f.whoBlock) })
	m := newModel(context.Background(), f, Options{Now: func() time.Time { return now }, Interval: 5 * time.Second})
	run(t, m, tickMsg{}) // the first refresh, as Init
	wantScreen(t, m, "laptop", "10.87.0.2")
	run(t, m, tickMsg{})
	keys(t, m, "r")
	if n := f.whoCalls.Load(); n != 1 {
		t.Fatalf("%d calls of WhoAmI while the first one runs, want 1", n)
	}
}

// TestRefreshDeadline (plan 67 B4, R3): one refresh has 10 seconds, not the 20 seconds of a change.
func TestRefreshDeadline(t *testing.T) {
	var left time.Duration
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"}, onWho: func(ctx context.Context) {
		d, _ := ctx.Deadline()
		left = time.Until(d)
	}}
	start(t, f)
	if left <= 0 || left > 10*time.Second {
		t.Fatalf("the refresh has %s", left)
	}
}

// TestAgeFromGoodFetch (plan 67 B4, TUI-04): after a failed refresh the footer keeps the time of the last good data;
// a good refresh sets it again.
func TestAgeFromGoodFetch(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	clock := now
	m.o.Now = func() time.Time { return clock }
	clock = now.Add(time.Minute)
	f.hostsErr = errors.New("unavailable")
	keys(t, m, "r")
	wantScreen(t, m, "devices: unavailable", "(data of 1m ago)", "updated 12:00:00")
	dontWantScreen(t, m, "updated 12:01:00")
	f.hostsErr = nil
	keys(t, m, "r")
	wantScreen(t, m, "updated 12:01:00")
}

// TestRefreshBackoff (plan 67 B4, R4): after a failed refresh the next server refresh waits twice the interval, up to
// 60 seconds; the local status still updates at each tick.
func TestRefreshBackoff(t *testing.T) {
	f := adminFake(t)
	m := loggedIn(t, f)
	clock := now
	m.o.Now = func() time.Time { return clock }
	m.o.Interval = 5 * time.Second
	f.hostsErr = errors.New("unavailable")
	keys(t, m, "r")
	calls := f.whoCalls.Load()
	clock = clock.Add(5 * time.Second)
	run(t, m, tickMsg{})
	if n := f.whoCalls.Load(); n != calls {
		t.Fatalf("a server refresh 5 s after a failure (%d calls)", n-calls)
	}
	clock = clock.Add(5 * time.Second)
	run(t, m, tickMsg{})
	if n := f.whoCalls.Load(); n != calls+1 {
		t.Fatalf("no server refresh 10 s after a failure (%d calls)", n-calls)
	}
	for range 10 { // each failure doubles the wait; at most 60 s
		clock = clock.Add(time.Hour)
		run(t, m, tickMsg{})
	}
	if w := m.nextRemote.Sub(clock); w != 60*time.Second {
		t.Fatalf("the wait after many failures is %s", w)
	}
}

// TestNoServerText (plan 67 B8, DOCS-FLOWS-05): when no server node answers, the TUI says it in the words of all
// frontends, with the local state of the device.
func TestNoServerText(t *testing.T) {
	f := &fake{who: &apiv1.WhoAmIResponse{DeviceId: "dev_1"},
		whoErr: connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 192.0.2.1:443: connection refused"))}
	m := start(t, f)
	m.w = 200
	wantScreen(t, m, "laptop", "error: No server node answered. This device continues to operate")
	dontWantScreen(t, m, "identity: unavailable")
}
