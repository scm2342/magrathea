package fsm

import (
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// extraNode puts another active node into the state (a voter or not) and returns its signer; it reports the
// features of this binary, so that the gates stay open.
func (n *adminNet) extraNode(id, ip string) sign.Signer {
	n.t.Helper()
	key, _, err := sign.GenerateEd25519()
	if err != nil {
		n.t.Fatal(err)
	}
	n.exec(`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state,
		created_ms) SELECT ?, network_id, ?, 'nonvoter', ?, ?, ?, randomblob(32), 0, 'active', created_ms
		FROM nodes LIMIT 1`, id, id, ip, "fd00::"+id[len(id)-2:], key.Public().Key)
	mustApply(n.t, n.apply(n.nodeCommand(key, id, raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: id, BinaryVersion: "0.39.2", Features: Features()})))
	return key
}

// TestSealTimeAhead (S-177): one node seals an entry 100 years ahead. The entries of the honest nodes after it must
// still apply: one node can not move the time of the state.
func TestSealTimeAhead(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	bad := n.extraNode("nod_bad01", "10.87.0.241")
	n.extraNode("nod_hon02", "10.87.0.242")
	future := n.now + 100*365*24*3600_000
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.ReportNodeVersion{NodeId: "nod_bad01",
		BinaryVersion: "0.39.2", Features: Features()}, bad)
	env := &raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION, Payload: s.Body,
		Signer: "nod_bad01", Signatures: s.Signatures}
	mustApply(t, n.apply(sealEnvelope(t, env, "nod_bad01", future, bad)))
	// An honest change set and an honest node command after it.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.group("web")), nil)))
	node := n.nodeID()
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.39.2",
		Features: Features()})))
	// The digests of the recent honest entries stay: a replay of the last entry is refused.
	if res := n.apply(n.log[len(n.log)-1]); !res.Rejected() {
		t.Error("a replay of an honest entry after the entry ahead applied")
	}
}

// TestSealAhead (S-177): the leader refuses a forwarded entry with a seal time more than the tolerance ahead.
func TestSealAhead(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	entry := func(ms int64) []byte {
		b, _ := proto.Marshal(&raftv1.Envelope{SubmittedMs: ms})
		return b
	}
	if err := SealAhead(entry(now.UnixMilli()+timeToleranceMs), now); err != nil {
		t.Errorf("within the tolerance: %v", err)
	}
	if err := SealAhead(entry(now.UnixMilli()+timeToleranceMs+1), now); err == nil {
		t.Error("an entry after the tolerance was accepted")
	}
}

// TestSealTimeWithoutGate (S-177): while a node lacks the gate check/fixes-0.39.2, the time of the state is the newest
// seal time of all entries, as in the older releases (the same result on each node).
func TestSealTimeWithoutGate(t *testing.T) {
	n := newAdminNet(t)
	var old []string
	for _, f := range Features() {
		if f != featureFixes0392 {
			old = append(old, f)
		}
	}
	key, _, _ := sign.GenerateEd25519()
	n.exec(`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state,
		created_ms) SELECT 'nod_old01', network_id, 'old', 'nonvoter', '10.87.0.243', 'fd00::243', ?, randomblob(32), 0,
		'active', created_ms FROM nodes LIMIT 1`, key.Public().Key)
	mustApply(t, n.apply(n.nodeCommand(key, "nod_old01", raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: "nod_old01", BinaryVersion: "0.39.1", Features: old})))
	n.enableAll() // all features, but not the gate: nod_old01 lacks it
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.ReportNodeVersion{NodeId: "nod_old01",
		BinaryVersion: "0.39.1", Features: old}, key)
	env := &raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION, Payload: s.Body,
		Signer: "nod_old01", Signatures: s.Signatures}
	mustApply(t, n.apply(sealEnvelope(t, env, "nod_old01", n.now+3600_000, key)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(n.group("web")), nil)), "older than the time of the state")
	if ok, err := sealTimesActive(ctx, n.db); err != nil || ok {
		t.Errorf("the seal times are active without the gate: %v %v", ok, err)
	}
}
