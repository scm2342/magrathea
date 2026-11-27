package agent

import (
	"context"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// freezer is a TCP proxy that can stop to forward data while it keeps the connections open: a network that drops
// all packets (for example, a laptop that goes offline).
type freezer struct {
	l      net.Listener
	frozen atomic.Bool
	mu     sync.Mutex
	conns  []net.Conn
}

func newFreezer(t *testing.T, target string) *freezer {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &freezer{l: l}
	t.Cleanup(func() {
		l.Close()
		f.mu.Lock()
		for _, c := range f.conns {
			c.Close()
		}
		f.mu.Unlock()
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			f.mu.Lock()
			f.conns = append(f.conns, c, u)
			f.mu.Unlock()
			go f.pipe(c, u)
			go f.pipe(u, c)
		}
	}()
	return f
}

func (f *freezer) pipe(dst, src net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 && !f.frozen.Load() {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// TestFrozenConnection: when the network drops all packets of an open connection, each call of the agent ends
// after callTimeout. Thus, the agent can install the bootstrap certificate before the operational certificate
// expires (plans/08 G4; found by the VM test resilience-single).
func TestFrozenConnection(t *testing.T) {
	old := callTimeout
	callTimeout = time.Second
	t.Cleanup(func() { callTimeout = old })
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	var shift atomic.Int64
	a := newAgent(dir, func() time.Time { return time.Now().Add(time.Duration(shift.Load())) })
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	endpoint := a.state.Endpoints[0]
	f := newFreezer(t, endpoint[len("https://"):])
	proxy := "https://" + f.l.Addr().String()
	// Only the proxy, with the pins of the node (the endpoints of the descriptor must be in the manifest, F06).
	a.testTargets = func(ts []target) []target {
		ts = slices.DeleteFunc(ts, func(t target) bool { return t.base != endpoint })
		for i := range ts {
			ts[i].base = proxy
		}
		return ts[:min(len(ts), 1)]
	}
	c := a.newClient()
	if err := a.Step(ctx, c, 300*time.Millisecond); err != nil {
		t.Fatalf("step through the proxy: %v", err)
	}
	// The connection stays open, but no packet arrives; a renewal is due.
	f.frozen.Store(true)
	shift.Store(int64(9 * time.Hour))
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- a.Step(ctx, c, 300*time.Millisecond) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("step without a network succeeded")
		}
		t.Logf("step ended after %v: %v", time.Since(start), err)
	case <-time.After(15 * time.Second):
		t.Fatal("the step did not end: a call without a deadline on a dead connection")
	}
}

// TestStopDuringLongPoll: a node stops without an error while an agent waits in the long-poll (a stop of the
// systemd unit is not a failure).
func TestStopDuringLongPoll(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- a.Step(ctx, a.newClient(), time.Minute) }()
	time.Sleep(500 * time.Millisecond) // the long-poll waits on the node
	start := time.Now()
	n.stop() // reports an error of Run
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("stop took %v", d)
	}
	<-done
}
