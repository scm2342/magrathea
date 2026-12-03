package fsm

import (
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestRevokeDeviceSelf (release 0.33, plan 41 §2.2, ADR-0070 P-01): a device revokes itself with a body that its
// signing key signed; the body of device A does not revoke device B; a node alone (without the signature of the
// device) can not; another network, the gate of the new command, and a repeated body.
func TestRevokeDeviceSelf(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	var netID string
	if err := n.db.QueryRow(`SELECT id FROM networks`).Scan(&netID); err != nil {
		t.Fatal(err)
	}
	pat := n.addUser("pat")
	body := func(device, network string) *signv1.DeviceSelfRevocation {
		return &signv1.DeviceSelfRevocation{Version: 1, NetworkId: network, DeviceId: device, TimeMs: n.now, OsUser: "pat"}
	}
	entry := func(b *signv1.DeviceSelfRevocation, key sign.Signer) []byte {
		r, err := sign.SignMessage(sign.PurposeLeave, b, key)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RevokeDeviceSelf{Revocation: r, TimeMs: n.now}, n.f.node)
		data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REVOKE_DEVICE_SELF,
			Payload: s.Body, Signer: node, Signatures: s.Signatures})
		return data
	}
	state := func(id string) string {
		var s string
		_ = n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, id).Scan(&s)
		return s
	}
	// The gate: a new command needs the report of each node.
	wantReject(t, n.apply(entry(body(pat.device, netID), pat.key)), "needs a newer Magrathea")
	mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.33.0",
		Features: Features()})))

	wantReject(t, n.apply(entry(body(n.owner.device, netID), pat.key)), "signature")         // the body of A for B
	wantReject(t, n.apply(entry(body(pat.device, netID), n.f.node)), "signature")            // a node without the device
	wantReject(t, n.apply(entry(body(pat.device, "net_other"), pat.key)), "another network") // another network
	wrongPurpose, _ := sign.SignMessage(sign.PurposeRevokeLocal, body(pat.device, netID), pat.key)
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RevokeDeviceSelf{Revocation: wrongPurpose, TimeMs: n.now}, n.f.node)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_REVOKE_DEVICE_SELF,
		Payload: s.Body, Signer: node, Signatures: s.Signatures})
	wantReject(t, n.apply(data), "signature") // another purpose
	if state(pat.device) == "revoked" || state(n.owner.device) == "revoked" {
		t.Fatal("revoked by a refused entry")
	}
	mustApply(t, n.apply(entry(body(pat.device, netID), pat.key)))
	if state(pat.device) != "revoked" || state(n.owner.device) != "active" {
		t.Fatalf("states after the self-revocation: pat %s, owner %s", state(pat.device), state(n.owner.device))
	}
	mustApply(t, n.apply(entry(body(pat.device, netID), pat.key))) // a repeated body: no change
	if state(pat.device) != "revoked" {
		t.Fatal("not revoked after the repeated body")
	}
}
