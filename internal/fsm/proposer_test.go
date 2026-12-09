package fsm

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/sign"
)

// testProposer is a proposer of a test: its ID and its key.
type testProposer struct {
	id  string
	key sign.Signer
}

// newProposer makes a proposer of the types with a change set of the owner (critical: a step-up).
func (n *adminNet) newProposer(name string, types ...string) testProposer {
	n.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		n.t.Fatal(err)
	}
	p := testProposer{id: newID(n.t, ids.Proposer, n.f.now), key: sign.NewEd25519Signer(priv)}
	mustApply(n.t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.CreateProposer{Id: p.id, Name: name, PublicKey: pub,
		Types: types, ExpiresMs: n.now + DefaultProposerLife.Milliseconds()}), v2{stepUp: true})))
	return p
}

// proposerDoc is a PROPOSE_CHANGE_SET version 3 of the proposer: the operations of the plan of doc, signed by key.
func (n *adminNet) proposerDoc(p testProposer, key sign.Signer, list []*raftv1.Operation, doc []byte) ([]byte, string) {
	n.t.Helper()
	d, err := netdoc.Parse(doc)
	if err != nil {
		n.t.Fatal(err)
	}
	var types []string
	for _, t := range netdoc.Types {
		if d.Has(t) {
			types = append(types, t)
		}
	}
	h := sha256.Sum256(doc)
	c := &raftv1.ChangeSet{Version: 1, Id: newID(n.t, ids.ChangeSet, n.f.now), NetworkId: n.f.payload.GetNetworkId(),
		BaseRevision: n.revision(), Operations: list, ProposerId: p.id, CreatedMs: n.now, ExpiresMs: n.now + 7*86400_000,
		Origin: "config: ci", DocumentHash: h[:], DocumentTypes: types}
	signed, err := sign.SignMessage(sign.PurposeChangeSet, c, key)
	if err != nil {
		n.t.Fatal(err)
	}
	payload, _ := proto.Marshal(&raftv1.ProposeChangeSet{ChangeSet: signed, TimeMs: n.now, Document: doc})
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 3, Type: raftv1.CommandType_COMMAND_TYPE_PROPOSE_CHANGE_SET,
		Payload: payload, Signer: p.id})
	return data, c.GetId()
}

// withdrawProposer is the rejection of the proposer of its own change set.
func (n *adminNet) withdrawProposer(p testProposer, id string) []byte {
	n.t.Helper()
	var raw []byte
	var base uint64
	if err := n.db.QueryRow(`SELECT signed, base_revision FROM change_sets WHERE id = ?`, id).Scan(&raw, &base); err != nil {
		n.t.Fatal(err)
	}
	s := &signv1.Signed{}
	_ = proto.Unmarshal(raw, s)
	h := sha256.Sum256(s.GetBody())
	signed, _ := sign.SignMessage(sign.PurposeApproval, &raftv1.Approval{Version: 1, ChangeSetHash: h[:], BaseRevision: base,
		Decision: raftv1.Approval_DECISION_REJECT, ProposerId: p.id, TimeMs: n.now}, p.key)
	payload, _ := proto.Marshal(&raftv1.ApproveChangeSet{Approval: signed, TimeMs: n.now})
	data, _ := proto.Marshal(&raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_APPROVE_CHANGE_SET,
		Payload: payload, Signer: p.id})
	return data
}

// TestProposerChangeSet (plan 43 §6, §11): the checks of CreateProposer, the signature of the key of the proposer, the
// object types of the proposer, the approval of a human with the step-up for the change set, the limit of 3 open
// proposals, the withdrawal by the proposer, and the revocation that ends the open proposals.
func TestProposerChangeSet(t *testing.T) {
	n := documentState(t)
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetUserState{UserId: n.owner.user, State: "active"}),
		v2{stepUp: true})))
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for want, o := range map[string]*raftv1.CreateProposer{
		"DNS label": {Id: newID(t, ids.Proposer, n.f.now), Name: "Bad Name", PublicKey: pub, Types: []string{"policy"},
			ExpiresMs: n.now + 3600_000},
		"object type": {Id: newID(t, ids.Proposer, n.f.now), Name: "ci", PublicKey: pub, Types: []string{"users"},
			ExpiresMs: n.now + 3600_000},
		"at most": {Id: newID(t, ids.Proposer, n.f.now), Name: "ci", PublicKey: pub, Types: []string{"policy"},
			ExpiresMs: n.now + 400*86400_000},
		"Ed25519": {Id: newID(t, ids.Proposer, n.f.now), Name: "ci", PublicKey: pub[:16], Types: []string{"policy"},
			ExpiresMs: n.now + 3600_000},
	} {
		wantReject(t, n.apply(n.changeSetV2(n.owner, ops(o), v2{stepUp: true, effects: noPreview})), want)
	}
	if r := (&changeSet{}).operationsRisk(ops(&raftv1.CreateProposer{})); r != RiskCritical {
		t.Errorf("the risk of CreateProposer: %v", r)
	}
	ci := n.newProposer("ci", netdoc.TypeGroups, netdoc.TypeMemberships, netdoc.TypePolicy)
	dnsOnly := n.newProposer("dnsbot", netdoc.TypeDNS)
	doc, list := docPlan(t, n, nil)

	// The key of the proposer, its types.
	other, _, _ := sign.GenerateEd25519()
	data, _ := n.proposerDoc(ci, other, list, doc)
	wantReject(t, n.apply(data), "signature of proposer")
	data, _ = n.proposerDoc(dnsOnly, dnsOnly.key, list, doc)
	wantReject(t, n.apply(data), "not a type of the proposer")

	// A proposal waits for a human: the approval of the owner with the step-up for this change set applies it.
	data, id := n.proposerDoc(ci, ci.key, list, doc)
	mustApply(t, n.apply(data))
	if n.state(id) != "proposed" {
		t.Fatalf("the proposal of the proposer: %s", n.state(id))
	}
	wantReject(t, n.apply(n.decide(n.owner, id, raftv1.Approval_DECISION_APPROVE, true, n.now)), "step-up for this change set")
	n.approveDoc(t, id)
	if n.state(id) != "applied" {
		t.Fatalf("after the approval of the owner: %s", n.state(id))
	}
	var proposer string
	if err := n.db.QueryRow(`SELECT proposer_id FROM change_sets WHERE id = ?`, id).Scan(&proposer); err != nil || proposer != ci.id {
		t.Errorf("the proposer of the change set: %q %v", proposer, err)
	}

	// Three open proposals on a revision; the withdrawal of the proposer.
	doc2, list2 := docPlan(t, n, func(d *netdoc.Document) { d.Groups["db"] = netdoc.Group{Description: "the database"} })
	var open []string
	for range 3 {
		data, id := n.proposerDoc(ci, ci.key, list2, doc2)
		mustApply(t, n.apply(data))
		open = append(open, id)
	}
	data, _ = n.proposerDoc(ci, ci.key, list2, doc2)
	wantReject(t, n.apply(data), "open proposals")
	mustApply(t, n.apply(n.withdrawProposer(ci, open[0])))
	if n.state(open[0]) != "rejected" {
		t.Errorf("after the withdrawal: %s", n.state(open[0]))
	}
	wantReject(t, n.apply(n.withdrawProposer(dnsOnly, open[1])), "only its own")

	// The revocation ends the open proposals and refuses new ones.
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.RevokeProposer{ProposerId: ci.id}), v2{stepUp: true})))
	if n.state(open[1]) != "rejected" || n.state(open[2]) != "rejected" {
		t.Errorf("the open proposals after the revocation: %s %s", n.state(open[1]), n.state(open[2]))
	}
	data, _ = n.proposerDoc(ci, ci.key, list2, doc2)
	wantReject(t, n.apply(data), "revoked")
}

// TestProposerFourEyes (plan 43 §6.4): four-eyes counts humans only: a high change set of a proposer needs the
// approvals of two owners or admins.
func TestProposerFourEyes(t *testing.T) {
	n := documentState(t)
	ci := n.newProposer("ci", netdoc.TypeGroups, netdoc.TypeMemberships, netdoc.TypePolicy)
	bob := n.addUserV2("bob", "admin")
	// A document that deletes all groups: high (the deletion rule).
	doc, list := docPlan(t, n, func(d *netdoc.Document) {
		d.Groups, d.Memberships = map[string]netdoc.Group{}, map[string][]string{}
		p := ""
		d.Policy = &p
	})
	data, id := n.proposerDoc(ci, ci.key, list, doc)
	mustApply(t, n.apply(data))
	n.approveDoc(t, id)
	if n.state(id) != "proposed" {
		t.Fatalf("a high change set of a proposer after one human: %s", n.state(id))
	}
	var raw []byte
	_ = n.db.QueryRow(`SELECT signed FROM change_sets WHERE id = ?`, id).Scan(&raw)
	s := &signv1.Signed{}
	_ = proto.Unmarshal(raw, s)
	h := sha256.Sum256(s.GetBody())
	mustApply(t, n.apply(n.decideWith(bob, id, raftv1.Approval_DECISION_APPROVE,
		func(se *signv1.Session) { se.StepUpChangeSet = h[:] }, n.now)))
	if n.state(id) != "applied" {
		t.Fatalf("after the second human: %s", n.state(id))
	}
}

// addUserV2 is addUser in a network that uses change sets of version 2: an active user with the roles and a device;
// the owner becomes active too (four-eyes counts active owners and admins).
func (n *adminNet) addUserV2(login string, roles ...string) party {
	t := n.t
	t.Helper()
	u := &raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: login, DisplayName: login, Roles: roles}
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(u, n.token("t-"+login, "user", u.Id, "auto", 1),
		&raftv1.SetUserState{UserId: u.Id, State: "active"}, &raftv1.SetUserState{UserId: n.owner.user, State: "active"}),
		v2{stepUp: true})))
	key, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	var dev string
	mustApply(t, n.apply(n.enroll("t-"+login, login+"-pc", func(p *raftv1.EnrollDevice) {
		p.SigningPubkey = key.Public().Key
		dev = p.DeviceId
	})))
	return party{u.Id, key, dev}
}
