package server

import (
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestSealEntries (F08 and F20 of the security review of 0.11.0): the node seals each entry that it submits: its
// ID, its time, and its signature over the whole envelope (purpose raft-envelope).
func TestSealEntries(t *testing.T) {
	e := newEnv(t, time.Second)
	in, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_APPLY_CHANGE_SET,
		Payload: []byte("payload"), Signer: "usr_x"})
	out, err := e.srv.seal(in)
	if err != nil {
		t.Fatal(err)
	}
	env := &raftv1.Envelope{}
	if err := proto.Unmarshal(out, env); err != nil {
		t.Fatal(err)
	}
	if env.GetSubmitter() != e.srv.cfg.NodeID || env.GetSubmittedMs() <= 0 || string(env.GetPayload()) != "payload" {
		t.Fatalf("envelope %v", env)
	}
	sigs := env.GetSubmitterSignatures()
	env.SubmitterSignatures = nil
	body, _ := proto.MarshalOptions{Deterministic: true}.Marshal(env)
	if err := sign.VerifyAll(sign.PurposeRaftEnvelope, &signv1.Signed{Body: body, Signatures: sigs}, e.srv.signer.Public()); err != nil {
		t.Fatalf("seal: %v", err)
	}
}
