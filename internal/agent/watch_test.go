package agent

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// TestWatchStatus (release 0.29, plan 37): the status at once without a known hash; with the known hash, the answer
// comes when the status changes, or after the wait; the order of the tunnels does not change the hash.
func TestWatchStatus(t *testing.T) {
	old := statusCheck
	statusCheck = 10 * time.Millisecond
	defer func() { statusCheck = old }()
	var running atomic.Bool
	running.Store(true)
	get := func() *localv1.GetStatusResponse {
		return &localv1.GetStatusResponse{NebulaRunning: running.Load(), Tunnels: []*localv1.LocalTunnel{{Name: "a"}, {Name: "b"}}}
	}
	ctx := context.Background()
	st, h := watchStatus(ctx, "", time.Second, get)
	if !st.GetNebulaRunning() || h == "" {
		t.Fatalf("the first answer: %v %q", st, h)
	}
	start := time.Now()
	if _, h2 := watchStatus(ctx, h, 100*time.Millisecond, get); h2 != h || time.Since(start) < 90*time.Millisecond {
		t.Errorf("an unchanged status must wait: %v", time.Since(start))
	}
	go func() { time.Sleep(50 * time.Millisecond); running.Store(false) }()
	start = time.Now()
	st, h3 := watchStatus(ctx, h, 5*time.Second, get)
	if st.GetNebulaRunning() || h3 == h || time.Since(start) > 2*time.Second {
		t.Errorf("a change must answer at once: %v %v", st.GetNebulaRunning(), time.Since(start))
	}
	swapped := &localv1.GetStatusResponse{Tunnels: []*localv1.LocalTunnel{{Name: "b"}, {Name: "a"}}}
	same := &localv1.GetStatusResponse{Tunnels: []*localv1.LocalTunnel{{Name: "a"}, {Name: "b"}}}
	if StatusHash(swapped) != StatusHash(same) {
		t.Error("the order of the tunnels changes the hash")
	}
	if swapped.GetTunnels()[0].GetName() != "b" {
		t.Error("StatusHash changed its input")
	}
}
