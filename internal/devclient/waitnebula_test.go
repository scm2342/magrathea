package devclient

import (
	"context"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

// olderStatusAgent has no WatchStatus; Nebula runs from the second GetStatus.
type olderStatusAgent struct {
	identityOnly
	calls atomic.Int32
}

func (a *olderStatusAgent) GetStatus(context.Context, *connect.Request[localv1.GetStatusRequest]) (
	*connect.Response[localv1.GetStatusResponse], error) {
	return connect.NewResponse(&localv1.GetStatusResponse{NebulaRunning: a.calls.Add(1) >= 2}), nil
}

// TestWaitNebulaOlderAgent (DOCS-FLOWS-13): an agent without WatchStatus is polled until Nebula runs.
func TestWaitNebulaOlderAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sock")
	l, err := listenAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	a := &olderStatusAgent{}
	_, h := localv1connect.NewLocalAgentServiceHandler(a)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	s, err := DialSocket(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok, err := s.WaitNebula(context.Background(), 5*time.Second)
	if err != nil || !ok || !st.GetNebulaRunning() || a.calls.Load() != 2 {
		t.Fatalf("WaitNebula = %v %v %v after %d calls", st, ok, err, a.calls.Load())
	}
	a.calls.Store(-100) // Nebula does not run in the time
	if st, ok, err := s.WaitNebula(context.Background(), 1500*time.Millisecond); err != nil || ok || st == nil {
		t.Fatalf("WaitNebula without Nebula = %v %v %v", st, ok, err)
	}
}

// staleErrorAgent reports the error of the last probe (the socket of Nebula is not there yet) until Nebula runs from
// the third GetStatus.
type staleErrorAgent struct {
	identityOnly
	calls atomic.Int32
}

func (a *staleErrorAgent) GetStatus(context.Context, *connect.Request[localv1.GetStatusRequest]) (
	*connect.Response[localv1.GetStatusResponse], error) {
	if a.calls.Add(1) >= 3 {
		return connect.NewResponse(&localv1.GetStatusResponse{NebulaRunning: true}), nil
	}
	return connect.NewResponse(&localv1.GetStatusResponse{
		NebulaError: "dial unix /run/magrathea/nebula.sock: connect: no such file or directory"}), nil
}

// TestWaitNebulaStaleError (the VM test nm-plugin): right after a connect, the status can still have the error of
// the stopped Nebula; the wait continues until Nebula runs, and an error counts only at the end of the time.
func TestWaitNebulaStaleError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sock")
	l, err := listenAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	a := &staleErrorAgent{}
	_, h := localv1connect.NewLocalAgentServiceHandler(a)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	s, err := DialSocket(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok, err := s.WaitNebula(context.Background(), 10*time.Second)
	if err != nil || !ok || !st.GetNebulaRunning() {
		t.Fatalf("WaitNebula = %v %v %v after %d calls", st, ok, err, a.calls.Load())
	}
	a.calls.Store(-100) // the error stays: at the end of the time, the last status has it
	st, ok, err = s.WaitNebula(context.Background(), 1500*time.Millisecond)
	if err != nil || ok || st.GetNebulaError() == "" {
		t.Fatalf("WaitNebula with an error that stays = %v %v %v", st, ok, err)
	}
}
