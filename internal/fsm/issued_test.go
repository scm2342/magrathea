package fsm

import (
	"bytes"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

func (n *adminNet) issued(by sign.Signer, certs ...*raftv1.IssuedCert) []byte {
	s, _ := sign.SignMessage(sign.PurposeRaftCommand, &raftv1.RecordIssuedCerts{Certs: certs}, by)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECORD_ISSUED_CERTS,
		Payload: s.Body, Signer: n.f.manifest.GetNodes()[0].GetId(), Signatures: s.Signatures})
	return data
}

func TestRecordIssuedCerts(t *testing.T) {
	n := newAdminNet(t)
	node := n.f.manifest.GetNodes()[0].GetId()
	fp := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	cert := func(b byte, device string, notAfter int64) *raftv1.IssuedCert {
		return &raftv1.IssuedCert{Fingerprint: fp(b), DeviceId: device, NodeId: node, Kind: "operational",
			Groups: []string{"mg:member", "eng"}, NotBeforeMs: 1, NotAfterMs: notAfter}
	}
	dev := n.owner.device

	wantReject(t, n.apply(n.issued(n.owner.key, cert(1, dev, 10))), "signature")
	wantReject(t, n.apply(n.issued(n.f.node)), "0 certificates")
	for name, c := range map[string]*raftv1.IssuedCert{
		"fingerprint length": {Fingerprint: []byte{1}, NodeId: node, Kind: "operational", NotBeforeMs: 1, NotAfterMs: 2},
		"is not the signer":  {Fingerprint: fp(2), NodeId: "nod_other", Kind: "operational", NotBeforeMs: 1, NotAfterMs: 2},
		"kind":               {Fingerprint: fp(2), NodeId: node, Kind: "root", NotBeforeMs: 1, NotAfterMs: 2},
		"not_after":          {Fingerprint: fp(2), NodeId: node, Kind: "bootstrap", NotBeforeMs: 2, NotAfterMs: 2},
		"unknown device":     {Fingerprint: fp(2), DeviceId: "dev_gone", NodeId: node, Kind: "bootstrap", NotBeforeMs: 1, NotAfterMs: 2},
	} {
		wantReject(t, n.apply(n.issued(n.f.node, c)), name)
	}

	// A device certificate and a node certificate (no device); the same batch again changes nothing.
	nodeCert := cert(3, "", 50)
	mustApply(t, n.apply(n.issued(n.f.node, cert(1, dev, 100), nodeCert)))
	mustApply(t, n.apply(n.issued(n.f.node, cert(1, dev, 999))))
	var notAfter int64
	if err := n.db.QueryRow(`SELECT not_after_ms FROM issued_certs WHERE fingerprint = ?`, fp(1)).Scan(&notAfter); err != nil || notAfter != 100 {
		t.Errorf("not_after %d %v: the first record stays", notAfter, err)
	}
	if c := count(t, n.db, "issued_certs"); c != 2 {
		t.Errorf("%d issued certs", c)
	}
	if c := count(t, n.db, "issued_cert_groups"); c != 4 {
		t.Errorf("%d groups", c)
	}

	// A revoked device: a later certificate makes reuse_after later, an earlier one does not.
	n.addProfileToken("srv", "auto", 0)
	mustApply(t, n.apply(n.enroll("srv", "db", nil)))
	var db string
	n.db.QueryRow(`SELECT id FROM devices WHERE name = 'db'`).Scan(&db)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDeviceState{DeviceId: db, State: "revoked"}), nil)))
	reuse := func() int64 {
		var r int64
		if err := n.db.QueryRow(`SELECT reuse_after_ms FROM ip_allocations WHERE host_number = 17`).Scan(&r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	before := reuse()
	mustApply(t, n.apply(n.issued(n.f.node, cert(4, db, before-pki.ClockTolerance.Milliseconds()-1000))))
	if reuse() != before {
		t.Errorf("an earlier certificate changed reuse_after")
	}
	late := before + 3_600_000
	mustApply(t, n.apply(n.issued(n.f.node, cert(5, db, late))))
	if got, want := reuse(), late+pki.ClockTolerance.Milliseconds(); got != want {
		t.Errorf("reuse_after %d, want %d", got, want)
	}
	// The owner's device is active: its address is held, no change.
	var held int64
	n.db.QueryRow(`SELECT count(*) FROM ip_allocations WHERE device_id = ? AND reuse_after_ms IS NULL`, dev).Scan(&held)
	if held != 1 {
		t.Error("the address of an active device changed")
	}
}
