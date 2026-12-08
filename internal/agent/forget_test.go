package agent

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestForget (release 0.33, plan 41 §2.2, ADR-0070 P-01, P-07, P-12): the typed name; without a node the state
// stays and the answer has the signed text; a body of another key is refused by the node; with the node the device
// is revoked, the state is deleted (the wrapping credentials and the marker stay), the join file is named, and Run
// ends; the statement again: "already revoked"; SignRequestHeader refuses the path of the self-revocation.
func TestForget(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"agent-key.cred", ProtectionFile} { // the host credentials (ADR-0062) stay
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	joinFile := filepath.Join(t.TempDir(), "join.mgjoin")
	if err := os.WriteFile(joinFile, []byte("MGJ1:x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sw := &fakeSwitcher{}
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: -1, Switcher: sw,
		JoinFile: joinFile})
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	l := &localService{a}
	forget := func(ctx context.Context, name string, local bool) (*localv1.ForgetResponse, error) {
		r, err := l.Forget(ctx, connect.NewRequest(&localv1.ForgetRequest{NetworkName: name, LocalOnly: local}))
		if err != nil {
			return nil, err
		}
		return r.Msg, nil
	}
	if _, err := forget(self(), "other", false); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("another name: %v", err)
	}
	// SignRequestHeader does not sign the call of the self-revocation (P-01).
	h := sha256.Sum256(nil)
	if _, err := l.SignRequestHeader(self(), connect.NewRequest(&localv1.SignRequestHeaderRequest{Method: "POST",
		Path: apiv1connect.EnrollServiceLeaveNetworkProcedure, BodySha256: h[:]})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("SignRequestHeader with the path of LeaveNetwork: %v", err)
	}
	// No node (here: the context ends): the state stays, the answer has the reason and the text.
	gone, cancel := context.WithCancel(self())
	cancel()
	res, err := forget(gone, "home", false)
	if err != nil || res.GetDeleted() || res.GetRevoked() || res.GetError() == "" {
		t.Fatalf("forget without a node: %+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "agent.json")); err != nil {
		t.Fatalf("the state after a failed forget: %v", err)
	}
	statement, err := ParseLeaveStatement(res.GetStatement())
	if err != nil {
		t.Fatalf("the statement %q: %v", res.GetStatement(), err)
	}
	// leaveCall sends a body to the first node that answers (the targets in the order of the agent).
	leaveCall := func(s *signv1.Signed) (*apiv1.LeaveNetworkResponse, error) {
		c := a.newClient()
		var err error
		for _, tg := range a.targets() {
			var r *connect.Response[apiv1.LeaveNetworkResponse]
			r, err = apiv1connect.NewEnrollServiceClient(c.http(tg), tg.base).LeaveNetwork(ctx,
				connect.NewRequest(&apiv1.LeaveNetworkRequest{Revocation: s}))
			if !retryable(ctx, err) {
				if err != nil {
					return nil, err
				}
				return r.Msg, nil
			}
		}
		return nil, err
	}
	// A body for this device, signed by another key: refused by the node.
	other, _, _ := sign.GenerateEd25519()
	body := &signv1.DeviceSelfRevocation{}
	_ = proto.Unmarshal(statement.GetBody(), body)
	forged, _ := sign.SignMessage(sign.PurposeLeave, body, other)
	if _, err := leaveCall(forged); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("a forged self-revocation: %v", err)
	}

	stopped := make(chan struct{})
	stop := context.CancelFunc(func() { close(stopped) })
	a.runStop.Store(&stop)
	res, err = forget(self(), "home", false)
	if err != nil || !res.GetRevoked() || !res.GetDeleted() || res.GetJoinFile() != joinFile {
		t.Fatalf("forget: %+v %v", res, err)
	}
	var left []string
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		left = append(left, e.Name())
	}
	slices.Sort(left)
	if !slices.Equal(left, []string{"agent-key.cred", forgottenFile, ProtectionFile}) || sw.stops != 1 {
		t.Fatalf("after the forget: %v, %d stops", left, sw.stops)
	}
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end after the forget")
	}
	r, err := leaveCall(statement)
	if err != nil || !r.GetAlreadyRevoked() {
		t.Fatalf("the statement again: %v %v", r, err)
	}
	// A new agent in this directory is "not joined".
	if err := newAgent(dir, nil).Load(); err == nil {
		t.Error("the state loads after the forget")
	}
}

// TestSignRequestHeaderServices (S-70, SR-2026-12-03): the agent signs requests of a frontend only for the services
// of the frontends, not for the AgentService (the calls of the device itself).
func TestSignRequestHeaderServices(t *testing.T) {
	a := switchAgent(t, nil)
	a.state.NodeID = "nod_1"
	a.sign, _, _ = sign.GenerateEd25519()
	l := &localService{a}
	h := sha256.Sum256(nil)
	for path, ok := range map[string]bool{
		apiv1connect.AgentServiceReportStatusProcedure: false, apiv1connect.AgentServiceRenewProcedure: false,
		apiv1connect.AgentServiceWatchConfigProcedure: false, apiv1connect.EnrollServiceLeaveNetworkProcedure: false,
		apiv1connect.AdminServiceListDevicesProcedure: true, apiv1connect.AuthServiceLoginProcedure: true,
		apiv1connect.ConfigServiceExportProcedure: true, // plan 43
	} {
		_, err := l.SignRequestHeader(self(), connect.NewRequest(&localv1.SignRequestHeaderRequest{Method: "POST",
			Path: path, BodySha256: h[:]}))
		if ok != (connect.CodeOf(err) != connect.CodePermissionDenied) {
			t.Errorf("%s: %v", path, err)
		}
	}
}
