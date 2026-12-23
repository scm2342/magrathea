//go:build !magrathea_agent

package main

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

type userDeviceAgent struct {
	localv1connect.UnimplementedLocalAgentServiceHandler
	setGrant int
}

func (f *userDeviceAgent) GetStatus(context.Context, *connect.Request[localv1.GetStatusRequest]) (
	*connect.Response[localv1.GetStatusResponse], error) {
	return connect.NewResponse(&localv1.GetStatusResponse{UserDevice: true}), nil
}

func (f *userDeviceAgent) GetIdentity(context.Context, *connect.Request[localv1.GetIdentityRequest]) (
	*connect.Response[localv1.GetIdentityResponse], error) {
	return connect.NewResponse(&localv1.GetIdentityResponse{}), nil
}

func (f *userDeviceAgent) SetGrant(context.Context, *connect.Request[localv1.SetGrantRequest]) (
	*connect.Response[localv1.SetGrantResponse], error) {
	f.setGrant++
	return connect.NewResponse(&localv1.SetGrantResponse{}), nil
}

// TestReportsServiceOffUserDevice (S-508, SR-2026-12-23): magrathea reports service off refuses on a device of a user:
// there it would withdraw the reporting grant without the question of magrathea reports grant withdraw.
func TestReportsServiceOffUserDevice(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	l, err := listenAgent(sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &userDeviceAgent{}
	_, h := localv1connect.NewLocalAgentServiceHandler(f)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	var out, errb bytes.Buffer
	code := run([]string{"reports", "-socket", sock, "service", "off"}, &out, &errb)
	if code == 0 || f.setGrant != 0 || !strings.Contains(errb.String(), "magrathea reports grant withdraw") {
		t.Errorf("exit %d, %d withdrawals: %s%s", code, f.setGrant, out.String(), errb.String())
	}
}
