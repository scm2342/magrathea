package fsm

import (
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/sign"
)

// oldNode adds a node that lacks the features without (a node of an older release), then enables the rest: the gates
// are a ratchet, so the old node comes first.
func (n *adminNet) oldNode(without ...string) {
	n.t.Helper()
	var old []string
	for _, f := range Features() {
		if !slices.Contains(without, f) {
			old = append(old, f)
		}
	}
	key, _, _ := sign.GenerateEd25519()
	n.exec(`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state,
		created_ms) SELECT 'nod_old01', network_id, 'old', 'nonvoter', '10.87.0.243', 'fd00::243', ?, randomblob(32), 0,
		'active', created_ms FROM nodes LIMIT 1`, key.Public().Key)
	mustApply(n.t, n.apply(n.nodeCommand(key, "nod_old01", raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: "nod_old01", BinaryVersion: "0.39.2", Features: old})))
	n.enableAll()
}

// TestAccessRequestEnrollWithoutGate (S-194, SR-2026-12-09): while a node lacks check/consent-types, the state machine
// ignores RecordAccessRequest.enroll (a node of 0.39.2 does not know it): no check and no store, the same result.
func TestAccessRequestEnrollWithoutGate(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(FeatureConsentTypes)
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetRequestAccess{On: true}), v2{stepUp: true})))
	key, _, _ := sign.GenerateEd25519()
	other, _, _ := sign.GenerateEd25519()
	b := &apiv1.EnrollBody{Version: 1, DeviceName: "phone", NebulaPubkey: randKey(t), SigningPubkey: key.Public().Key,
		TimeMs: n.now}
	signed, _ := sign.SignMessage(sign.PurposeEnroll, b, key)
	forged, _ := sign.SignMessage(sign.PurposeEnroll, b, other)
	id := newID(t, ids.Access, n.f.now)
	mustApply(t, n.apply(n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_ACCESS_REQUEST,
		&raftv1.RecordAccessRequest{RequestId: id, EnrollBody: signed.GetBody(), TimeMs: n.now, Enroll: forged})))
	var stored []byte
	if err := n.db.QueryRow(`SELECT enroll_signed FROM access_requests WHERE id = ?`, id).Scan(&stored); err != nil || stored != nil {
		t.Errorf("the signed body without the gate: %d bytes %v", len(stored), err)
	}
}

// TestDocumentFieldsWithoutGate (S-194): while a node lacks check/config-document, PROPOSE versions 1 and 2 with the
// fields of a document give the result of 0.39.2 (the fields are unknown there), not a refusal.
func TestDocumentFieldsWithoutGate(t *testing.T) {
	n := newAdminNet(t)
	n.oldNode(featureConfigDocument)
	doc, list := docPlan(t, n, func(d *netdoc.Document) {
		p := "allow from group:db to group:db tcp/5432\n"
		d.Policy = &p
	})
	data, _ := n.docProposal(n.owner, list, doc, true, 2, func(p *raftv1.ProposeChangeSet) { p.Document = nil })
	// The result of 0.39.2: the change set is a normal proposal (here it waits for the step-up of F31), not a refusal
	// of the fields of a document.
	if res := n.apply(data); res.Rejected() && strings.Contains(res.Reason, "document") {
		t.Errorf("PROPOSE version 2 with a document hash without the gate: %s", res.Reason)
	}
}

// TestConsentGatesClosed (S-214, SR-2026-12-09): each gate of plan 47 steps c and d refuses its part while a node lacks
// it (the other operations are open: the refusal comes from this gate, not from op/78).
func TestConsentGatesClosed(t *testing.T) {
	for _, c := range []struct {
		feature string
		op      *raftv1.PutDocument
		want    string
	}{
		{featureDebugGrant, &raftv1.PutDocument{Type: consent.TypeDebugGrant, Title: "G", Target: "network",
			DebugGrant: &signv1.DebugGrant{}}, "debug grant needs release 0.40"},
		{FeatureConsentTypes, &raftv1.PutDocument{Type: consent.TypeGuest, Title: "G", Text: "x", Target: "network",
			Required: true, AcceptValidMs: 86400_000}, "need release 0.40"},
		{featurePrivacy1, &raftv1.PutDocument{Type: consent.TypePrivacy, Title: "P", Target: "network"},
			"generator of privacy"},
		{featureExitNotice1, &raftv1.PutDocument{Type: consent.TypeExitNotice, Title: "E", Target: "network"},
			"generator of exit-notice"},
	} {
		t.Run(c.feature, func(t *testing.T) {
			n := newAdminNet(t)
			n.oldNode(c.feature)
			c.op.DocumentId = newID(t, ids.Document, n.f.now)
			wantReject(t, n.apply(n.changeSet(n.owner, ops(c.op), nil)), c.want)
		})
	}
	// RECORD_GRANT needs the gate too.
	n := newAdminNet(t)
	n.oldNode(featureDebugGrant)
	wantReject(t, n.apply(n.grant(n.owner, n.owner.key, "doc_x", nil, "accept", n.now, 0)), "RECORD_GRANT needs release 0.40")
}

// TestGates040Closed (S-241, SR-2026-12-09b): while a node lacks a gate of plan 47 (release 0.40), the state machine
// refuses the documents and the operations of the gate, with the reason; a node of 0.39.2 does not know them.
func TestGates040Closed(t *testing.T) {
	doc := func(typ, target string) *raftv1.Operation {
		return &raftv1.Operation{Op: &raftv1.Operation_PutDocument{PutDocument: &raftv1.PutDocument{DocumentId: newID(t, ids.Document, time.Now()),
			Type: typ, Title: "A document", Text: "The text.", Target: target, AcceptValidMs: 90 * 86400_000}}}
	}
	for gate, op := range map[string]*raftv1.Operation{
		featureRoleAttestation:     doc(consent.TypeRole, "role:admin"),
		featureAccessReview:        doc(consent.TypeAccessReview, "network"),
		featureBreakGlassReason:    doc(consent.TypeBreakGlass, "network"),
		featureApprovalAttestation: doc(consent.TypeDeviceApproval, "network"),
		featureBackupKey:           doc(consent.TypeBackupKey, "network"),
		featureCarrierGrant:        doc(consent.TypeCarrier, "network"),
		featureLockedGrant:         doc(consent.TypeLockedSettings, "network"),
	} {
		t.Run(gate, func(t *testing.T) {
			n := newAdminNet(t)
			n.oldNode(gate)
			wantPreviewReject(t, n, n.owner, []*raftv1.Operation{op}, "needs release 0.40")
		})
	}
	t.Run("holder of a backup key", func(t *testing.T) {
		n := newAdminNet(t)
		n.oldNode(featureBackupKey)
		wantPreviewReject(t, n, n.owner, ops(&raftv1.SetBackupKeyHolder{Recipient: "age1x", UserId: n.owner.user}), "needs release 0.40")
	})
}

// TestDeviceGrantFeatureHold (S-241, question 384): the device features of the grants stay where they are until the
// first document of their type: a network without a carrier document does not start the notice, even when all devices
// report the feature; the first document starts it.
func TestDeviceGrantFeatureHold(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	hour := time.Hour.Milliseconds()
	base := n.now - n.now%hour + hour
	n.reportFeatures(n.owner.device, n.now, DeviceFeatureCarrier)
	mustApply(t, n.apply(n.featureStep(n.f.node, base, DeviceFeatureCarrier)))
	if p, _, _ := n.featurePhase(DeviceFeatureCarrier); p == "notice" || p == "enabled" {
		t.Fatalf("without a carrier document: phase %s", p)
	}
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.PutDocument{DocumentId: newID(t, ids.Document, n.f.now),
		Type: consent.TypeCarrier, Title: "Carrier", Text: "Our rule.", Target: "network"}), v2{stepUp: true})))
	mustApply(t, n.apply(n.featureStep(n.f.node, base+hour, DeviceFeatureCarrier)))
	if p, _, _ := n.featurePhase(DeviceFeatureCarrier); p != "notice" {
		t.Fatalf("after the first carrier document: phase %s", p)
	}
}
