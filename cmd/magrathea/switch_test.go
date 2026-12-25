//go:build !magrathea_agent

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

// switchAgent is an agent whose Nebula runs after the third status (runAfter; 0: never), or has an error.
type switchAgent struct {
	localv1connect.UnimplementedLocalAgentServiceHandler
	calls     atomic.Int32
	runAfter  int32
	nebulaErr string
}

func (a *switchAgent) GetIdentity(context.Context, *connect.Request[localv1.GetIdentityRequest]) (
	*connect.Response[localv1.GetIdentityResponse], error) {
	return connect.NewResponse(&localv1.GetIdentityResponse{DeviceId: "d1"}), nil
}

func (a *switchAgent) SetConnected(context.Context, *connect.Request[localv1.SetConnectedRequest]) (*connect.Response[localv1.SetConnectedResponse], error) {
	return connect.NewResponse(&localv1.SetConnectedResponse{}), nil
}

func (a *switchAgent) WatchStatus(_ context.Context, r *connect.Request[localv1.WatchStatusRequest]) (*connect.Response[localv1.WatchStatusResponse], error) {
	n := a.calls.Add(1)
	if r.Msg.GetKnownHash() != "" {
		time.Sleep(10 * time.Millisecond) // a long-poll: the status changes
	}
	st := &localv1.GetStatusResponse{NebulaRunning: a.runAfter > 0 && n >= a.runAfter, NebulaError: a.nebulaErr}
	return connect.NewResponse(&localv1.WatchStatusResponse{Status: st, Hash: fmt.Sprint(n)}), nil
}

func serveSwitchAgent(t *testing.T, a *switchAgent) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "agent.sock")
	l, err := listenAgent(sock)
	if err != nil {
		t.Fatal(err)
	}
	_, h := localv1connect.NewLocalAgentServiceHandler(a)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// DOCS-FLOWS-13 (plan 67 B9): connect prints "Connected" only after Nebula runs; disconnect tells first that the
// agent sends its last report (up to 10 s).
func TestConnectWaitsForNebula(t *testing.T) {
	old := nebulaWait
	nebulaWait = 2 * time.Second
	t.Cleanup(func() { nebulaWait = old })
	sock := serveSwitchAgent(t, &switchAgent{runAfter: 3})
	var out, errb bytes.Buffer
	if code := run([]string{"connect", "-socket", sock}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "Connecting") || !strings.Contains(out.String(), "Connected: Nebula runs") {
		t.Errorf("connect: exit %d: %q %q", code, out.String(), errb.String())
	}
	// Nebula does not run in the time: a text, not "Connected".
	nebulaWait = 200 * time.Millisecond
	sock = serveSwitchAgent(t, &switchAgent{})
	out.Reset()
	if code := run([]string{"connect", "-socket", sock}, &out, &errb); code != 0 || strings.Contains(out.String(), "Connected:") ||
		!strings.Contains(out.String(), "Nebula does not run yet") {
		t.Errorf("connect without Nebula: exit %d: %q", code, out.String())
	}
	// Nebula has an error: the error, exit code 1.
	sock = serveSwitchAgent(t, &switchAgent{nebulaErr: "the configuration is not valid"})
	out.Reset()
	errb.Reset()
	if code := run([]string{"connect", "-socket", sock}, &out, &errb); code != 1 ||
		!strings.Contains(errb.String(), "the configuration is not valid") {
		t.Errorf("connect with a Nebula error: exit %d: %q %q", code, out.String(), errb.String())
	}
	sock = serveSwitchAgent(t, &switchAgent{})
	out.Reset()
	if code := run([]string{"disconnect", "-socket", sock}, &out, &errb); code != 0 ||
		!strings.HasPrefix(out.String(), "Disconnecting: Nebula stops") || !strings.Contains(out.String(), "Disconnected:") {
		t.Errorf("disconnect: exit %d: %q", code, out.String())
	}
}
