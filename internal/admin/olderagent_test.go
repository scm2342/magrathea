package admin

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

// oldAgent is an agent of release 0.16: it knows GetIdentity, not GetDebug (release 0.17).
type oldAgent struct {
	localv1connect.UnimplementedLocalAgentServiceHandler
}

func (oldAgent) GetIdentity(context.Context, *connect.Request[localv1.GetIdentityRequest]) (*connect.Response[localv1.GetIdentityResponse], error) {
	return connect.NewResponse(&localv1.GetIdentityResponse{DeviceId: "dev_1"}), nil
}

// TestOlderAgent (found by the user, 2026-11-29; plan 33): a frontend that is newer than the agent of its device
// gets a clear message, not "unimplemented: 404 Not Found".
func TestOlderAgent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle(localv1connect.NewLocalAgentServiceHandler(oldAgent{}))
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	s, err := DialSocket(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Debug(t.Context())
	if !errors.Is(err, ErrOlderAgent) || !strings.Contains(err.Error(), "restart") {
		t.Errorf("the error: %v", err)
	}
}
