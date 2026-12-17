//go:build !magrathea_agent

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

// notJoinedAgent is an agent socket in the mode "not joined" that records the start of the onboarding and ends it.
type notJoinedAgent struct {
	localv1connect.UnimplementedLocalAgentServiceHandler
	start *localv1.StartOnboardRequest
}

func (f *notJoinedAgent) GetStatus(context.Context, *connect.Request[localv1.GetStatusRequest]) (
	*connect.Response[localv1.GetStatusResponse], error) {
	return connect.NewResponse(&localv1.GetStatusResponse{NotJoined: true}), nil
}

// GetIdentity fails before the join, as the agent (internal/agent: errNotJoined).
func (f *notJoinedAgent) GetIdentity(context.Context, *connect.Request[localv1.GetIdentityRequest]) (
	*connect.Response[localv1.GetIdentityResponse], error) {
	return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("this device did not join a network yet"))
}

func (f *notJoinedAgent) StartOnboard(_ context.Context, r *connect.Request[localv1.StartOnboardRequest]) (
	*connect.Response[localv1.StartOnboardResponse], error) {
	f.start = r.Msg
	return connect.NewResponse(&localv1.StartOnboardResponse{Session: "s1"}), nil
}

func (f *notJoinedAgent) WatchOnboard(context.Context, *connect.Request[localv1.WatchOnboardRequest]) (
	*connect.Response[localv1.WatchOnboardResponse], error) {
	return connect.NewResponse(&localv1.WatchOnboardResponse{Done: true, Error: "stopped by the test"}), nil
}

// TestJoinMethodThroughAgent (release 0.44): `magrathea join` with -request or -idp goes to the guided onboarding
// of the agent with the method and its flags (macOS: the agent makes the keys); before, these flags skipped the
// agent, and -agent-only refused them.
func TestJoinMethodThroughAgent(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	l, err := listenAgent(sock)
	if err != nil {
		t.Fatal(err)
	}
	fake := &notJoinedAgent{}
	_, h := localv1connect.NewLocalAgentServiceHandler(fake)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	for _, c := range []struct {
		args  []string
		check func(*localv1.StartOnboardRequest) bool
	}{
		{[]string{"-request", "-claim-name", "Alice", "-accept-documents"}, func(r *localv1.StartOnboardRequest) bool {
			return r.GetMethod() == "request" && r.ClaimName != nil && r.GetClaimName() == "Alice" && r.ClaimEmail != nil &&
				r.GetAcceptDocuments()
		}},
		{[]string{"-idp", "corp", "-device"}, func(r *localv1.StartOnboardRequest) bool {
			return r.GetMethod() == "oidc" && r.GetIdp() == "corp" && r.GetDevice() && !r.GetWeb() && r.ClaimName == nil
		}},
		{[]string{"-web"}, func(r *localv1.StartOnboardRequest) bool { return r.GetMethod() == "oidc" && r.GetWeb() }},
		{nil, func(r *localv1.StartOnboardRequest) bool { return r.GetMethod() == "" }},
	} {
		fake.start = nil
		var out, errb bytes.Buffer
		args := append([]string{"join", "-dir", t.TempDir(), "-agent-socket", sock, "-agent-only", "-yes", "-name",
			"laptop"}, c.args...)
		code := run(append(args, "MGJ1:AAAA"), &out, &errb)
		if code == 0 || !strings.Contains(errb.String(), "stopped by the test") || fake.start == nil ||
			!c.check(fake.start) || fake.start.GetInput() != "MGJ1:AAAA" {
			t.Errorf("%v: exit %d, %s%s; the start: %v", c.args, code, out.String(), errb.String(), fake.start)
		}
	}
}
