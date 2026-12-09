package fsm

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestAccessRequest (release 0.22, plan 32 §5.2, §12.4): only when the network accepts requests; the body without a
// token; a denial; an approval for a new user makes the device with the lowest free address; the risk; off deletes
// the open requests.
func TestAccessRequest(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	refused := func(o ...any) []byte {
		return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true, effects: make([]byte, 32)})
	}
	request := func(name string, edit func(*apiv1.EnrollBody)) (string, []byte) {
		b := &apiv1.EnrollBody{Version: 1, DeviceName: name, NebulaPubkey: randKey(t), SigningPubkey: randKey(t)}
		if edit != nil {
			edit(b)
		}
		body, _ := proto.Marshal(b)
		id := newID(t, ids.Access, n.f.now)
		return id, n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ACCESS_REQUEST,
			&raftv1.RecordAccessRequest{RequestId: id, EnrollBody: body, ClaimedName: "Dana", ClaimedEmail: "dana@example.com",
				TimeMs: n.now})
	}
	_, e := request("phone", nil)
	wantReject(t, n.apply(e), "accepts no access requests")
	if r := (&changeSet{}).operationsRisk(ops(&raftv1.SetRequestAccess{On: true})); r != RiskHigh {
		t.Errorf("risk on: %v", r)
	}
	if r := (&changeSet{}).operationsRisk(ops(&raftv1.SetRequestAccess{}, &raftv1.DecideAccessRequest{})); r != RiskLow {
		t.Errorf("risk of off and a denial: %v", r)
	}
	mustApply(t, n.apply(change(&raftv1.SetRequestAccess{On: true})))
	if u := n.lastUndo(); len(u) != 1 || u[0].GetSetRequestAccess().GetOn() {
		t.Errorf("the undo: %v", u)
	}
	_, e = request("phone", func(b *apiv1.EnrollBody) { b.TokenHash = make([]byte, 32) })
	wantReject(t, n.apply(e), "has a token")
	_, e = request("Bad Name", nil)
	wantReject(t, n.apply(e), "DNS label")
	denied, e := request("tablet", nil)
	mustApply(t, n.apply(e))
	first, e := request("phone", nil)
	mustApply(t, n.apply(e))
	mustApply(t, n.apply(change(&raftv1.DecideAccessRequest{RequestId: denied})))
	wantReject(t, n.apply(refused(&raftv1.DecideAccessRequest{RequestId: denied, Approve: true,
		DeviceId: newID(t, ids.Device, n.f.now), UserId: n.owner.user})), "decided or expired")

	user := newID(t, ids.User, n.f.now)
	dev := newID(t, ids.Device, n.f.now)
	approve := &raftv1.DecideAccessRequest{RequestId: first, Approve: true, DeviceId: dev, Mode: "auto",
		NewUser: &raftv1.CreateUser{Id: user, Login: "dana", DisplayName: "Dana", Roles: []string{"admin"}}}
	if r := (&changeSet{}).operationsRisk(ops(approve)); r != RiskCritical {
		t.Errorf("risk of a new admin: %v", r)
	}
	approve.NewUser.Roles = nil
	if r := (&changeSet{}).operationsRisk(ops(approve)); r != RiskHigh {
		t.Errorf("risk of an approval: %v", r)
	}
	approve.UserId = n.owner.user
	wantReject(t, n.apply(refused(approve)), "one owner")
	approve.UserId = ""
	_, want4, _, err := NextDeviceAddrs(ctx, n.db, n.f.payload.GetNetworkId(), n.now)
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, n.apply(change(approve)))
	var owner, ip4, name, linked string
	if err := n.db.QueryRow(`SELECT d.owner_user_id, d.ip4, d.name, r.device_id FROM devices d
		JOIN access_requests r ON r.device_id = d.id WHERE d.id = ?`, dev).Scan(&owner, &ip4, &name, &linked); err != nil ||
		owner != user || ip4 != want4.String() || name != "phone" {
		t.Errorf("the device: %s %s %s %v", owner, ip4, name, err)
	}
	pending, e := request("watch", nil)
	mustApply(t, n.apply(e))
	mustApply(t, n.apply(change(&raftv1.SetRequestAccess{})))
	var undo []byte
	if err := n.db.QueryRow(`SELECT undo FROM revisions ORDER BY number DESC LIMIT 1`).Scan(&undo); err != nil || undo != nil {
		t.Errorf("off is reversible: %v", err)
	}
	var c int
	if err := n.db.QueryRow(`SELECT count(*) FROM access_requests WHERE id = ?`, pending).Scan(&c); err != nil || c != 0 {
		t.Errorf("the open request stays after off: %d %v", c, err)
	}
}

// TestAccessRequestDocuments (release 0.40, plan 47 §5.4): the requester accepts the required documents in the signed
// access request; the approval for a new user records them; a forged signature, or a body that is not the signed one,
// is refused; a hash of another version is no acceptance.
func TestAccessRequestDocuments(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), nil)))
	guest := &raftv1.PutDocument{DocumentId: newID(t, ids.Document, n.f.now), Type: consent.TypeGuest, Title: "Guests",
		Text: "Be a good guest.", Target: "network", Required: true, AcceptValidMs: 30 * 86400_000}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(guest), nil)))
	mustApply(t, n.apply(change(&raftv1.SetRequestAccess{On: true})))
	docs, err := JoinDocuments(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil || len(docs) != 1 || docs[0].GetId() != guest.DocumentId {
		t.Fatalf("the join documents: %v %v", docs, err)
	}
	request := func(name string, key sign.Signer, hashes [][]byte, edit func(*raftv1.RecordAccessRequest)) (string, []byte) {
		pub := key.Public().Key
		b := &apiv1.EnrollBody{Version: 1, DeviceName: name, NebulaPubkey: randKey(t), SigningPubkey: pub, TimeMs: n.now,
			AcceptedDocuments: hashes}
		signed, err := sign.SignMessage(sign.PurposeEnroll, b, key)
		if err != nil {
			t.Fatal(err)
		}
		id := newID(t, ids.Access, n.f.now)
		r := &raftv1.RecordAccessRequest{RequestId: id, EnrollBody: signed.GetBody(), ClaimedName: "Dana", TimeMs: n.now,
			Enroll: signed}
		if edit != nil {
			edit(r)
		}
		return id, n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ACCESS_REQUEST, r)
	}
	key, _, _ := sign.GenerateEd25519()
	other, _, _ := sign.GenerateEd25519()
	_, e := request("phone", key, [][]byte{docs[0].GetHash()}, func(r *raftv1.RecordAccessRequest) {
		forged, _ := sign.SignMessage(sign.PurposeEnroll, &apiv1.EnrollBody{DeviceName: "phone"}, other)
		r.Enroll = forged
	})
	wantReject(t, n.apply(e), "signed body is not the body")
	id, e := request("phone", key, [][]byte{docs[0].GetHash(), make([]byte, 32)}, nil)
	mustApply(t, n.apply(e))
	user, dev := newID(t, ids.User, n.f.now), newID(t, ids.Device, n.f.now)
	n.now += 1000
	mustApply(t, n.apply(change(&raftv1.DecideAccessRequest{RequestId: id, Approve: true, DeviceId: dev, Mode: "auto",
		NewUser: &raftv1.CreateUser{Id: user, Login: "dana", DisplayName: "Dana"}})))
	var count int
	var accepter string
	if err := n.db.QueryRow(`SELECT count(*), max(accepter) FROM consent_records WHERE user_id = ? AND document_id = ?`, user,
		guest.DocumentId).Scan(&count, &accepter); err != nil || count != 1 || accepter != "request" {
		t.Fatalf("the acceptance of the new user: %d %q %v", count, accepter, err)
	}
	if w, err := waiting(ctx, n.db, dev, n.now); err != nil || len(w) != 0 {
		t.Errorf("the new device waits for documents: %v %v", w, err)
	}
	// S-208 (SR-2026-12-09): the time of the acceptance is at most the time of the request (the body has the time of
	// the requester).
	key2, _, _ := sign.GenerateEd25519()
	id2, e2 := request("tablet", key2, [][]byte{docs[0].GetHash()}, func(r *raftv1.RecordAccessRequest) {
		b := &apiv1.EnrollBody{}
		_ = proto.Unmarshal(r.GetEnrollBody(), b)
		b.TimeMs = n.now + 10*365*86400_000
		signed, _ := sign.SignMessage(sign.PurposeEnroll, b, key2)
		r.EnrollBody, r.Enroll = signed.GetBody(), signed
	})
	mustApply(t, n.apply(e2))
	user2, dev2 := newID(t, ids.User, n.f.now), newID(t, ids.Device, n.f.now)
	mustApply(t, n.apply(change(&raftv1.DecideAccessRequest{RequestId: id2, Approve: true, DeviceId: dev2, Mode: "auto",
		NewUser: &raftv1.CreateUser{Id: user2, Login: "erin", DisplayName: "Erin"}})))
	var at int64
	if err := n.db.QueryRow(`SELECT time_ms FROM consent_records WHERE user_id = ?`, user2).Scan(&at); err != nil || at > n.now {
		t.Errorf("the time of the acceptance: %d (the request at %d) %v", at, n.now, err)
	}
	if titles, err := DocumentTitles(ctx, n.db, [][]byte{docs[0].GetHash()}); err != nil || len(titles) != 1 ||
		titles[0] != "Guests (version 1)" {
		t.Errorf("the titles: %v %v", titles, err)
	}
}

// TestAccessRequestAttestation (S-220, SR-2026-12-09b): with a required attestation device-approval, an approved
// access request makes a pending device (also with the mode auto): an approver then compares the verification code
// with device approve.
func TestAccessRequestAttestation(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	change := func(o ...any) []byte { return n.changeSetV2(n.owner, ops(o...), v2{stepUp: true}) }
	mustApply(t, n.apply(change(&raftv1.SetRequestAccess{On: true})))
	mustApply(t, n.apply(change(&raftv1.PutDocument{DocumentId: newID(t, ids.Document, n.f.now),
		Type: consent.TypeDeviceApproval, Title: "Approvals", Text: "I compared the verification code with the person.",
		Target: "network", Required: true})))
	for _, mode := range []string{"auto", "auto-restricted"} {
		b := &apiv1.EnrollBody{Version: 1, DeviceName: "phone-" + mode, NebulaPubkey: randKey(t), SigningPubkey: randKey(t)}
		body, _ := proto.Marshal(b)
		id := newID(t, ids.Access, n.f.now)
		mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ACCESS_REQUEST,
			&raftv1.RecordAccessRequest{RequestId: id, EnrollBody: body, ClaimedName: "Dana", TimeMs: n.now})))
		dev := newID(t, ids.Device, n.f.now)
		mustApply(t, n.apply(change(&raftv1.DecideAccessRequest{RequestId: id, Approve: true, DeviceId: dev, Mode: mode,
			UserId: n.owner.user})))
		var state string
		if err := n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, dev).Scan(&state); err != nil || state != "pending" {
			t.Errorf("the device of an access request with %s: %q %v", mode, state, err)
		}
	}
}
