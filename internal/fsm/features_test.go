package fsm

import (
	"errors"
	"slices"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// TestKnownOps: knownOps are the fields of Operation.op, and the base features are features of this binary.
func TestKnownOps(t *testing.T) {
	od := (&raftv1.Operation{}).ProtoReflect().Descriptor().Oneofs().ByName("op")
	if od.Fields().Len() != len(knownOps) {
		t.Errorf("Operation.op has %d fields, knownOps %d", od.Fields().Len(), len(knownOps))
	}
	for i := range od.Fields().Len() {
		if !knownOps[od.Fields().Get(i).Number()] {
			t.Errorf("operation %s is not in knownOps", od.Fields().Get(i).Name())
		}
	}
	have := Features()
	for f := range baseFeatures {
		if !slices.Contains(have, f) {
			t.Errorf("base feature %s is not a feature of this binary", f)
		}
	}
}

func (n *adminNet) report(by sign.Signer, signer string, p *raftv1.ReportNodeVersion) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, p, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		Payload: s.Body, Signer: signer, Signatures: s.Signatures})
	return data
}

// unknownOp returns an operation with the field number num that this binary does not know.
func unknownOp(num protowire.Number) *raftv1.Operation {
	op := &raftv1.Operation{}
	b := protowire.AppendTag(nil, num, protowire.BytesType)
	op.ProtoReflect().SetUnknown(protowire.AppendBytes(b, []byte{}))
	return op
}

// TestFeatureGate (plans/23, question 97): a new feature is enabled only when each active node reported it. Before,
// each node rejects it; after, a node that does not know it stops.
func TestFeatureGate(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()

	// Reports: only the node itself, with sorted features.
	// Without the ratchet (it has its own test, TestFeatureRatchet): the gate follows the reports.
	noRatchet := slices.DeleteFunc(Features(), func(f string) bool { return f == featureRatchet })
	good := &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.6.0", Features: noRatchet}
	wantReject(t, n.apply(n.report(n.owner.key, node, good)), "signature")
	wantReject(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: "nod_x", BinaryVersion: "1",
		Features: []string{"op/1"}})), "is not the signer")
	wantReject(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "1",
		Features: []string{"op/2", "op/1"}})), "not sorted")
	wantReject(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "1",
		Features: []string{"OP 1"}})), "feature")
	mustApply(t, n.apply(n.report(n.f.node, node, good)))
	var version string
	if err := n.db.QueryRow(`SELECT binary_version FROM node_versions WHERE node_id = ?`, node).Scan(&version); err != nil ||
		version != "0.6.0" {
		t.Fatalf("version %q %v", version, err)
	}

	// The operation 99: not reported, thus rejected (by all nodes).
	wantReject(t, n.apply(n.changeSet(n.owner, ops(unknownOp(99)), nil)),
		"operation 99 needs a newer Magrathea on the nodes n1 (0.6.0)")
	// A known operation with an unknown field: rejected (an old and a new binary could read it differently).
	op := &raftv1.Operation{Op: &raftv1.Operation_CreateGroup{CreateGroup: &raftv1.CreateGroup{Name: "x"}}}
	op.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(op), nil)), "with unknown fields")

	// Each node reports op/99 (a newer binary): now this binary does not know an enabled operation and stops.
	newer := &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.7.0",
		Features: append(slices.Clone(noRatchet), "op/99")}
	slices.Sort(newer.Features)
	mustApply(t, n.apply(n.report(n.f.node, node, newer)))
	before := dump(t, n.db)
	n.index++
	if _, err := n.m.Apply(ctx, n.index, 1, n.seal(n.changeSet(n.owner, ops(unknownOp(99)), nil))); !errors.Is(err, ErrUnknownCommand) {
		t.Fatalf("err = %v, want ErrUnknownCommand", err)
	}
	if dump(t, n.db) != before {
		t.Error("state changed")
	}
	n.index--

	// The same for a command version.
	newer.Features = append(newer.Features, "cmd/14/2")
	slices.Sort(newer.Features)
	mustApply(t, n.apply(n.report(n.f.node, node, newer)))
	data := n.report(n.f.node, node, good)
	env := &raftv1.Envelope{}
	_ = proto.Unmarshal(data, env)
	env.Version = 2
	data, _ = proto.Marshal(env)
	if _, err := n.m.Apply(ctx, n.index+1, 1, data); !errors.Is(err, ErrUnknownCommand) {
		t.Fatalf("command version 2: err = %v, want ErrUnknownCommand", err)
	}
	env.Version = 3
	data, _ = proto.Marshal(env)
	wantReject(t, n.apply(data), "REPORT_NODE_VERSION version 3 needs a newer Magrathea on the nodes n1 (0.7.0)")
}
