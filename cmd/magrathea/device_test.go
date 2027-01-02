//go:build !windows

package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
)

// proveAgentFake is an agent socket with the consent of the audience wonko after a call with consent.
type proveAgentFake struct {
	localv1connect.UnimplementedLocalAgentServiceHandler
	consented bool
	reqs      []*localv1.ProveDeviceRequest
	forgotten string
}

func (a *proveAgentFake) GetIdentity(context.Context, *connect.Request[localv1.GetIdentityRequest]) (*connect.Response[localv1.GetIdentityResponse], error) {
	return connect.NewResponse(&localv1.GetIdentityResponse{DeviceId: "dev_laptop"}), nil
}

func (a *proveAgentFake) ProveDevice(_ context.Context, r *connect.Request[localv1.ProveDeviceRequest]) (*connect.Response[localv1.ProveDeviceResponse], error) {
	a.reqs = append(a.reqs, r.Msg)
	if !a.consented && !r.Msg.GetConsent() {
		return connect.NewResponse(&localv1.ProveDeviceResponse{ConsentNeeded: true}), nil
	}
	a.consented = true
	return connect.NewResponse(&localv1.ProveDeviceResponse{Proof: "MGD1:proof", Voters: 3, MissingVoters: []string{"n3"}}), nil
}

func (a *proveAgentFake) ForgetProofAudience(_ context.Context, r *connect.Request[localv1.ForgetProofAudienceRequest]) (*connect.Response[localv1.ForgetProofAudienceResponse], error) {
	a.forgotten = r.Msg.GetAudience()
	return connect.NewResponse(&localv1.ForgetProofAudienceResponse{Removed: a.consented}), nil
}

// TestDeviceProve (plan 79 §4.11): the first proof for an audience needs the consent (a question in a terminal, or
// -yes); the command prints the proof and names the voters without a statement; -forget withdraws the consent; the
// request is checked before the call.
func TestDeviceProve(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "agent.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fake := &proveAgentFake{}
	_, h := localv1connect.NewLocalAgentServiceHandler(fake)
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
	cmd := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run(append([]string{"device", "prove", "-socket", sock}, args...), &out, &errb)
		return code, out.String(), errb.String()
	}
	data := strings.Repeat("ab", 32)
	nonce := strings.Repeat("01", 16)
	if code, out, errs := cmd("-audience", "wonko", "-data", data, "-nonce", nonce); code == 0 || out != "" ||
		!strings.Contains(errs, "needs your consent") || len(fake.reqs) != 1 || fake.reqs[0].GetConsent() {
		t.Fatalf("without a terminal and -yes: %d %q %q %v", code, out, errs, fake.reqs)
	}
	code, out, errs := cmd("-audience", "wonko", "-data", data, "-nonce", nonce, "-yes")
	if code != 0 || out != "MGD1:proof\n" || !strings.Contains(errs, "n3") || !fake.reqs[2].GetConsent() ||
		fake.reqs[2].GetAudience() != "wonko" || len(fake.reqs[2].GetNonce()) != 16 || len(fake.reqs[2].GetData()) != 32 {
		t.Fatalf("-yes: %d %q %q %v", code, out, errs, fake.reqs)
	}
	for _, args := range [][]string{{"-audience", "Wonko", "-data", data, "-nonce", nonce},
		{"-audience", "wonko", "-data", "xyz", "-nonce", nonce}, {"-audience", "wonko", "-data", data, "-nonce", "01"}} {
		n := len(fake.reqs)
		if code, _, _ := cmd(args...); code == 0 || len(fake.reqs) != n {
			t.Errorf("%v: %d (calls %d)", args, code, len(fake.reqs)-n)
		}
	}
	if code, _, _ := cmd("-audience", "wonko", "-forget", "wonko"); code != codeUsage {
		t.Errorf("-audience and -forget: %d", code)
	}
	if code, out, _ := cmd("-forget", "wonko"); code != 0 || fake.forgotten != "wonko" || !strings.Contains(out, "withdrawn") {
		t.Errorf("-forget: %d %q", code, out)
	}
}
