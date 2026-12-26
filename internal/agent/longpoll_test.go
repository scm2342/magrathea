package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/tlspin"
)

// pollNode is a fake node for the long-poll: early ends the long-poll with deadline_exceeded this long before the
// deadline of the request (as internal/server/agent.go at the end of its context); fail answers unavailable at once.
type pollNode struct {
	apiv1connect.UnimplementedAgentServiceHandler
	early time.Duration
	fail  bool
	calls atomic.Int32
}

func (p *pollNode) WatchConfig(ctx context.Context, _ *connect.Request[apiv1.WatchConfigRequest]) (*connect.Response[apiv1.WatchConfigResponse], error) {
	p.calls.Add(1)
	if p.fail {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("dial tcp 10.87.0.1:443: connect: network is unreachable"))
	}
	if dl, ok := ctx.Deadline(); ok {
		time.Sleep(time.Until(dl) - p.early)
	}
	return nil, connect.NewError(connect.CodeDeadlineExceeded, context.DeadlineExceeded)
}

func startPollNode(t *testing.T, p *pollNode, id string) target {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	crt, pin, err := tlspin.Certificate(key, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, h := apiv1connect.NewAgentServiceHandler(p)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{crt}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { srv.Close() })
	return target{base: "https://" + l.Addr().(*net.TCPAddr).String(), node: id, pins: [][]byte{pin}}
}

// pollAgent is a joined agent whose calls go only to the targets ts.
func pollAgent(t *testing.T, ts ...target) *Agent {
	t.Helper()
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: 300 * time.Millisecond})
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	a.probe = func(context.Context, *client) error { return nil }
	a.testTargets = func([]target) []target { return ts }
	a.manifestAt = a.opt.Now()
	a.lastReport.Store(a.opt.Now().UnixMilli())
	return a
}

// TestLongPollEndNoNextAddress (plan 69 E1): the node ends the long-poll with deadline_exceeded shortly before the
// timer of the agent. That is the normal end of the long-poll: the step has no error, and the agent does not call
// the next address (in the Nix sandbox, the overlay address fails at once with "network is unreachable").
func TestLongPollEndNoNextAddress(t *testing.T) {
	x, y := &pollNode{early: 20 * time.Millisecond}, &pollNode{fail: true}
	a := pollAgent(t, startPollNode(t, x, "nod_x"), startPollNode(t, y, "nod_y"))
	if err := a.configStep(context.Background(), a.newClient(), time.Second); err != nil {
		t.Fatalf("configStep after the normal end of the long-poll: %v", err)
	}
	if x.calls.Load() != 1 || y.calls.Load() != 0 {
		t.Fatalf("long-poll calls: first address %d (want 1), next address %d (want 0)", x.calls.Load(), y.calls.Load())
	}
}

// TestLongPollEarlyDeadlineNextAddress: deadline_exceeded long before the deadline of the long-poll is not its
// normal end (for example, a proxy with a short limit): the agent tries the next address, as before.
func TestLongPollEarlyDeadlineNextAddress(t *testing.T) {
	x, y := &pollNode{early: 4 * time.Second}, &pollNode{fail: true}
	a := pollAgent(t, startPollNode(t, x, "nod_x"), startPollNode(t, y, "nod_y"))
	err := a.configStep(context.Background(), a.newClient(), 5*time.Second)
	if x.calls.Load() != 1 || y.calls.Load() != 1 {
		t.Fatalf("long-poll calls: first address %d, next address %d (want 1 and 1)", x.calls.Load(), y.calls.Load())
	}
	if connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("error %v, want the unavailable of the last address", err)
	}
}

// TestNodeEndedPollLocalTimeout (SR-2026-12-26b, S-582): a local timeout (the dialer) in the last second of a long-poll
// is not the end of the node: the agent goes to the next address and does not record this one.
func TestNodeEndedPollLocalTimeout(t *testing.T) {
	wctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if nodeEndedPoll(wctx, connect.NewError(connect.CodeDeadlineExceeded, os.ErrDeadlineExceeded)) {
		t.Error("a local timeout is taken as the end of the node")
	}
}
