package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestEnvelopeSeal (F08 and F20 of the security review of 0.11.0): with the feature gate, each entry has the seal of
// the node that submits it (its signature over the whole envelope: the type, the signer, the payload, the time). The
// state machine refuses an entry without a seal or with a wrong one, the same seal twice, a node command of another
// node, an entry far before the newest time, a decision with an old time, and a credential change a second time.
func TestEnvelopeSeal(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	node := n.f.manifest.GetNodes()[0].GetId()
	raw := func(data []byte) Result { // apply without the automatic seal
		t.Helper()
		n.index++
		res, err := n.m.Apply(ctx, n.index, 1, data)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	env := func(data []byte) *raftv1.Envelope {
		e := &raftv1.Envelope{}
		if err := proto.Unmarshal(data, e); err != nil {
			t.Fatal(err)
		}
		return e
	}
	group := func(name string) []byte { return n.changeSetV2(n.owner, ops(n.group(name)), v2{}) }

	wantReject(t, raw(group("a")), "seal")
	other, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	wantReject(t, raw(sealEnvelope(t, env(group("b")), node, n.now+100, other)), "seal")
	wantReject(t, raw(sealEnvelope(t, env(group("c")), "nod_other", n.now+100, n.f.node)), "seal")

	// A valid seal; the same entry again is a replay.
	sealed := sealEnvelope(t, env(group("d")), node, n.now+1000, n.f.node)
	mustApply(t, raw(sealed))
	wantReject(t, raw(sealed), "replay")

	// A changed field (the type) breaks the seal.
	e := env(sealed)
	e.Type = raftv1.CommandType_COMMAND_TYPE_PROPOSE_CHANGE_SET
	tampered, _ := proto.Marshal(e)
	wantReject(t, raw(tampered), "seal")

	// A node command of another node: the signer is the submitter.
	rep := env(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "x", Features: Features()}))
	rep.Signer = "nod_someone"
	wantReject(t, raw(sealEnvelope(t, rep, node, n.now+1100, n.f.node)), "")

	// Far before the newest time (10 minutes): refused.
	wantReject(t, raw(sealEnvelope(t, env(group("e")), node, n.now+1000-11*60_000, n.f.node)), "older than")

	// A decision with an old time in its payload, with a new seal (F20: an old proposal or approval).
	n.now -= 3600_000
	old := group("f")
	n.now += 3600_000
	wantReject(t, raw(sealEnvelope(t, env(old), node, n.now+2000, n.f.node)), "older than")
}
