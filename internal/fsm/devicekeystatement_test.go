package fsm

import (
	"slices"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// deviceKeys is a SignEntitlements of the fixture node with only the statements, signed by key.
func (n *adminNet) deviceKeys(key sign.Signer, sts ...*signv1.DeviceKeyStatement) []byte {
	n.t.Helper()
	p := &raftv1.SignEntitlements{}
	for _, st := range sts {
		s, err := sign.SignMessage(sign.PurposeDeviceKey, st, key)
		if err != nil {
			n.t.Fatal(err)
		}
		p.DeviceKeys = append(p.DeviceKeys, s)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_SIGN_ENTITLEMENTS, p)
}

// entitlementsWithKeys is a SignEntitlements with the entitlement of the owner device and the statements.
func (n *adminNet) entitlementsWithKeys(sts ...*signv1.DeviceKeyStatement) []byte {
	n.t.Helper()
	e, err := statemodel.Entitlement(ctx, n.db, n.owner.device)
	if err != nil {
		n.t.Fatal(err)
	}
	e.VoterId, e.TimeMs, e.ValidUntilMs = n.nodeID(), n.now, n.now+3600_000
	s, err := sign.SignMessage(sign.PurposeEntitlement, e, n.f.node)
	if err != nil {
		n.t.Fatal(err)
	}
	p := &raftv1.SignEntitlements{Entitlements: []*signv1.Signed{s}}
	for _, st := range sts {
		k, err := sign.SignMessage(sign.PurposeDeviceKey, st, n.f.node)
		if err != nil {
			n.t.Fatal(err)
		}
		p.DeviceKeys = append(p.DeviceKeys, k)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_SIGN_ENTITLEMENTS, p)
}

// deviceKeyOf is the statement of the fixture node on the current key of the device.
func (n *adminNet) deviceKeyOf(device string) *signv1.DeviceKeyStatement {
	n.t.Helper()
	st := &signv1.DeviceKeyStatement{Version: 1, DeviceId: device, VoterId: n.nodeID(), TimeMs: n.now,
		ValidUntilMs: n.now + 3600_000}
	if err := n.db.QueryRow(`SELECT network_id, signing_pubkey, key_epoch FROM devices WHERE id = ?`, device).Scan(
		&st.NetworkId, &st.SigningPubkey, &st.KeyEpoch); err != nil {
		n.t.Fatal(err)
	}
	return st
}

func (n *adminNet) statementCount(device string) int {
	n.t.Helper()
	m, err := DeviceKeyStatements(ctx, n.db, device, time.UnixMilli(n.now))
	if err != nil {
		n.t.Fatal(err)
	}
	return len(m)
}

// TestDeviceKeyStatements (plan 79 §4.11): the voter signs the current key of a device in the scope of a gatekeeper;
// the state machine refuses a false signature, another voter or network, a time outside the tolerance and a long
// validity; it keeps no statement of a device outside a scope, of another key or key epoch; a key rotation and a
// revocation end the statements.
func TestDeviceKeyStatements(t *testing.T) {
	// Before the gate the statements are ignored, as by a node of 0.59 (it does not know the field): a batch with an
	// entitlement applies without a row, a batch with only statements is refused as empty.
	n0 := newAdminNet(t)
	node := n0.nodeID()
	mustApply(t, n0.apply(n0.report(n0.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.59.0",
		Features: slices.DeleteFunc(Features(), func(f string) bool { return f == FeatureGatekeeper })})))
	mustApply(t, n0.apply(n0.entitlementsWithKeys(n0.deviceKeyOf(n0.owner.device))))
	var rows int
	if err := n0.db.QueryRow(`SELECT count(*) FROM device_key_signatures`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("a statement before the gate: %d %v", rows, err)
	}
	wantReject(t, n0.apply(n0.deviceKeys(n0.f.node, n0.deviceKeyOf(n0.owner.device))), "0 entitlements and 0 statements")

	n := newGkNet(t)
	carol := n.carol.device
	edit := func(f func(*signv1.DeviceKeyStatement)) *signv1.DeviceKeyStatement {
		st := n.deviceKeyOf(carol)
		f(st)
		return st
	}
	// No gatekeeper: no scope.
	mustApply(t, n.apply(n.deviceKeys(n.f.node, n.deviceKeyOf(carol))))
	if c := n.statementCount(carol); c != 0 {
		t.Fatalf("a statement of a device in no scope: %d", c)
	}
	n.createGatekeeper("wonko", n.settings(n.managed))
	other, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.deviceKeys(other, n.deviceKeyOf(carol))), "the signature of the voter")
	wantReject(t, n.apply(n.deviceKeys(n.f.node, edit(func(s *signv1.DeviceKeyStatement) { s.VoterId = "nod_x" }))),
		"another version, voter or network")
	wantReject(t, n.apply(n.deviceKeys(n.f.node, edit(func(s *signv1.DeviceKeyStatement) { s.NetworkId = "net_x" }))),
		"another version, voter or network")
	wantReject(t, n.apply(n.deviceKeys(n.f.node, edit(func(s *signv1.DeviceKeyStatement) { s.Version = 2 }))),
		"another version, voter or network")
	wantReject(t, n.apply(n.deviceKeys(n.f.node, edit(func(s *signv1.DeviceKeyStatement) { s.ValidUntilMs = n.now + 60*86400_000 }))),
		"the end")
	wantReject(t, n.apply(n.deviceKeys(n.f.node, edit(func(s *signv1.DeviceKeyStatement) { s.ValidUntilMs = s.TimeMs }))),
		"the end")
	wantReject(t, n.apply(n.deviceKeys(n.f.node, edit(func(s *signv1.DeviceKeyStatement) {
		s.TimeMs, s.ValidUntilMs = n.now-3600_000, n.now
	}))), "older than the time of the state")
	wantReject(t, n.apply(n.deviceKeys(n.f.node, edit(func(s *signv1.DeviceKeyStatement) {
		s.TimeMs, s.ValidUntilMs = n.now+3600_000, n.now+7200_000
	}))), "after the time of the seal")
	// Another key or key epoch, and a device outside the scope: no row (a race with a rotation is not an error).
	mustApply(t, n.apply(n.deviceKeys(n.f.node, edit(func(s *signv1.DeviceKeyStatement) { s.KeyEpoch++ }),
		edit(func(s *signv1.DeviceKeyStatement) { s.SigningPubkey = other.Public().Key }), n.deviceKeyOf(n.owner.device))))
	if c := n.statementCount(carol) + n.statementCount(n.owner.device); c != 0 {
		t.Fatalf("a statement of another key or outside the scope: %d", c)
	}
	mustApply(t, n.apply(n.deviceKeys(n.f.node, n.deviceKeyOf(carol))))
	if c := n.statementCount(carol); c != 1 {
		t.Fatalf("the statement of the voter: %d", c)
	}
	// An older statement does not replace a newer one.
	mustApply(t, n.apply(n.deviceKeys(n.f.node, edit(func(s *signv1.DeviceKeyStatement) { s.TimeMs -= 1000 }))))
	if st, _, _ := OwnDeviceKey(ctx, n.db, carol, n.nodeID()); st.GetTimeMs() != n.now {
		t.Errorf("the newest statement stays: %d", st.GetTimeMs())
	}
	// After its end the statement does not count.
	if m, _ := DeviceKeyStatements(ctx, n.db, carol, time.UnixMilli(n.now+3600_000)); len(m) != 0 {
		t.Error("a statement after its end")
	}
	// A key rotation: the statement of the old key does not count.
	n.exec(`UPDATE devices SET key_epoch = key_epoch + 1 WHERE id = ?`, carol)
	if c := n.statementCount(carol); c != 0 {
		t.Error("a statement of the old key epoch counts")
	}
	mustApply(t, n.apply(n.deviceKeys(n.f.node, n.deviceKeyOf(carol))))
	if st, s, _ := OwnDeviceKey(ctx, n.db, carol, n.nodeID()); st.GetKeyEpoch() != n.deviceKeyOf(carol).GetKeyEpoch() ||
		!proto.Equal(st, n.deviceKeyOf(carol)) || s == nil {
		t.Errorf("the statement of the new key epoch: %v", st)
	}
	// A revoked device has no statement.
	n.exec(`UPDATE devices SET state = 'revoked' WHERE id = ?`, carol)
	if c := n.statementCount(carol); c != 0 {
		t.Error("a statement of a revoked device counts")
	}
}
