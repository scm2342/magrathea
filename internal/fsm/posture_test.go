package fsm

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func (n *adminNet) postures(by sign.Signer, ps ...*raftv1.DevicePosture) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecordPostures{Postures: ps}, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECORD_POSTURES,
		Payload: s.Body, Signer: n.f.manifest.GetNodes()[0].GetId(), Signatures: s.Signatures})
	return data
}

// TestRecordPostures (question 109): the feature gate, the checks, the last report of each device wins.
func TestRecordPostures(t *testing.T) {
	n := newAdminNet(t)
	custom, _ := proto.Marshal(&apiv1.Posture{Advanced: true})
	plain, _ := proto.Marshal(&apiv1.Posture{})
	p := &raftv1.DevicePosture{DeviceId: n.owner.device, ReportedMs: 100, Posture: custom}
	n.enableAll()
	wantReject(t, n.apply(n.postures(n.owner.key, p)), "signature")
	wantReject(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: "dev_x", ReportedMs: 1, Posture: plain})), "unknown device")
	wantReject(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device, Posture: []byte{0xff}})), "malformed")
	mustApply(t, n.apply(n.postures(n.f.node, p)))
	// An older report does not replace a newer one.
	mustApply(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device, ReportedMs: 50, Posture: plain})))
	var c bool
	if err := n.db.QueryRow(`SELECT custom_settings FROM device_postures WHERE device_id = ?`, n.owner.device).Scan(&c); err != nil || !c {
		t.Errorf("custom settings: %v %v", c, err)
	}
	mustApply(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device, ReportedMs: 200, Posture: plain})))
	if err := n.db.QueryRow(`SELECT custom_settings FROM device_postures WHERE device_id = ?`, n.owner.device).Scan(&c); err != nil || c {
		t.Errorf("after a newer report: %v %v", c, err)
	}
}

// TestPostureTimeAhead (S-179): a report time more than the tolerance after the seal is refused; else one node pins
// a false report that the agents can not replace.
func TestPostureTimeAhead(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	plain, _ := proto.Marshal(&apiv1.Posture{})
	wantReject(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device,
		ReportedMs: n.now + 3600_000, Posture: plain})), "after the time of the seal")
	mustApply(t, n.apply(n.postures(n.f.node, &raftv1.DevicePosture{DeviceId: n.owner.device, ReportedMs: n.now,
		Posture: plain})))
}
