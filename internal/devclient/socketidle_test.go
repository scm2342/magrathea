package devclient

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

type identityOnly struct {
	localv1connect.UnimplementedLocalAgentServiceHandler
}

func (identityOnly) GetIdentity(context.Context, *connect.Request[localv1.GetIdentityRequest]) (*connect.Response[localv1.GetIdentityResponse], error) {
	return connect.NewResponse(&localv1.GetIdentityResponse{DeviceId: "dev_1"}), nil
}

// TestSocketIdleConnections (found by the VM test nm-plugin, release 0.36): a frontend that dials the agent socket
// again and again (the tray) must not keep the idle connections open; the agent closes the connections of a user
// over its limit (S-80, 16), and then each call of the user fails with "unexpected EOF".
func TestSocketIdleConnections(t *testing.T) {
	old := idleConnTimeout
	idleConnTimeout = 100 * time.Millisecond
	t.Cleanup(func() { idleConnTimeout = old })
	path := filepath.Join(t.TempDir(), "agent.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var open atomic.Int32
	_, h := localv1connect.NewLocalAgentServiceHandler(identityOnly{})
	srv := &http.Server{Handler: h, ConnState: func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			open.Add(1)
		case http.StateClosed, http.StateHijacked:
			open.Add(-1)
		}
	}}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	for range 10 {
		if _, err := DialSocket(context.Background(), path); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for open.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := open.Load(); n > 0 {
		t.Fatalf("%d idle connections of the dials stay open", n)
	}
}
