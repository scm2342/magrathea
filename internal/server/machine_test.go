package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/machine"
	"github.com/scm2342/magrathea/internal/sign"
)

// TestMachineAllowList (plan 79 §4.1, step a): a signed request of a machine identity reaches only the procedures of
// the allow-list of its kind, through the real entry point; each other procedure is refused (fail closed). A key of a
// device can not be the key of a proposer.
func TestMachineAllowList(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	laptop := e.enroll(e.net.OwnerToken, "laptop")
	create := func(pub []byte) (string, string) {
		pid := mustID(ids.Proposer)
		res := e.changeSet(laptop, &raftv1.Operation{Op: &raftv1.Operation_CreateProposer{CreateProposer: &raftv1.CreateProposer{
			Id: pid, Name: "ci" + strings.ToLower(pid[len(pid)-4:]), PublicKey: pub, Types: []string{"groups"},
			ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}}})
		return pid, res.Reason
	}
	if _, reason := create(laptop.signer.Public().Key); !strings.Contains(reason, "in use") {
		t.Fatalf("the key of a device as a proposer: %q", reason)
	}
	key, _, _ := sign.GenerateEd25519()
	pid, reason := create(key.Public().Key)
	if reason != "" {
		t.Fatal(reason)
	}
	if _, reason := create(key.Public().Key); !strings.Contains(reason, "in use") {
		t.Fatalf("the key of a proposer as a second proposer: %q", reason)
	}
	m, err := e.srv.lookupMachine(ctx, key.Public().ID())
	if err != nil || m.kind != machine.Proposer || m.id != pid || m.proposer == nil || m.proposer.types[0] != "groups" {
		t.Fatalf("the machine identity: %+v %v", m, err)
	}
	call := func(proc string, msg proto.Message) int {
		body, _ := proto.Marshal(msg)
		header, err := sign.SignRequest(key, http.MethodPost, proc, e.net.NodeID, "", body, time.Now(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return e.post(proc, msg, header)
	}
	for proc, msg := range map[string]proto.Message{
		apiv1connect.AgentServiceGetManifestsProcedure:   &apiv1.GetManifestsRequest{},
		apiv1connect.AdminServiceListDevicesProcedure:    &apiv1.ListDevicesRequest{},
		apiv1connect.ConfigServiceListProposersProcedure: &apiv1.ListProposersRequest{},
	} {
		if code := call(proc, msg); code != http.StatusForbidden {
			t.Errorf("a proposer calls %s: %d", proc, code)
		}
	}
	if code := call(apiv1connect.ConfigServiceExportProcedure, &apiv1.ExportRequest{}); code != http.StatusOK {
		t.Errorf("a proposer calls Export: %d", code)
	}
	// A kind without an allow-list calls nothing.
	g := &machineCaller{kind: machine.Gatekeeper}
	for proc := range proposerProcedures {
		if g.allowed(proc) {
			t.Errorf("a gatekeeper can call %s", proc)
		}
	}
}
