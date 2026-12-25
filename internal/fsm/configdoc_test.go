package fsm

import (
	"crypto/sha256"
	"slices"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// docProposal is a ProposeChangeSet of version (3: a document) of author with the operations list and the document
// doc (canonical); approved: with the approval of the author (else it waits). edit changes the command last.
func (n *adminNet) docProposal(author party, list []*raftv1.Operation, doc []byte, approved bool, version uint32,
	edit func(*raftv1.ProposeChangeSet)) ([]byte, string) {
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
	env := &raftv1.Envelope{}
	if err := proto.Unmarshal(n.changeSetV2(author, list, v2{stepUp: true, editCS: func(c *raftv1.ChangeSet) {
		c.DocumentHash, c.DocumentTypes, c.Origin = h[:], types, "config: test"
	}}), env); err != nil {
		n.t.Fatal(err)
	}
	p := &raftv1.ApplyChangeSet{}
	if err := proto.Unmarshal(env.GetPayload(), p); err != nil {
		n.t.Fatal(err)
	}
	pc := &raftv1.ProposeChangeSet{ChangeSet: p.GetChangeSet(), TimeMs: p.GetTimeMs(), Document: doc}
	if approved {
		pc.Approvals = p.GetApprovals()
	}
	if edit != nil {
		edit(pc)
	}
	payload, _ := proto.Marshal(pc)
	data, _ := proto.Marshal(&raftv1.Envelope{Version: version, Type: raftv1.CommandType_COMMAND_TYPE_PROPOSE_CHANGE_SET,
		Payload: payload, Signer: author.user})
	return data, cs(p.GetChangeSet()).GetId()
}

// approveDoc approves a document proposal that waits, as its author: a proposal with an origin needs a step-up for
// this change set (F31).
func (n *adminNet) approveDoc(t *testing.T, id string) {
	t.Helper()
	var signed []byte
	_ = n.db.QueryRow(`SELECT signed FROM change_sets WHERE id = ?`, id).Scan(&signed)
	sc := &signv1.Signed{}
	_ = proto.Unmarshal(signed, sc)
	hash := sha256.Sum256(sc.GetBody())
	mustApply(t, n.apply(n.decideWith(n.owner, id, raftv1.Approval_DECISION_APPROVE,
		func(s *signv1.Session) { s.StepUpChangeSet = hash[:] }, n.now)))
}

// docPlan is a changed document of the state of documentState (a new group db with the owner as its member, a new
// policy), its canonical form and the operations of its plan.
func docPlan(t *testing.T, n *adminNet, edit func(*netdoc.Document)) ([]byte, []*raftv1.Operation) {
	t.Helper()
	cur, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := netdoc.Write(cur)
	doc, _ := netdoc.Parse(b)
	doc.Groups["db"] = netdoc.Group{Description: "the databases"}
	doc.Memberships["db"] = []string{n.ownerLogin(t)}
	policy := "allow from group:db to group:web tcp/5432\n"
	doc.Policy = &policy
	if edit != nil {
		edit(doc)
	}
	r, err := NewDocResolver(ctx, n.db, func() time.Time { return n.f.now })
	if err != nil {
		t.Fatal(err)
	}
	p, err := netdoc.Diff(cur, doc, r)
	if err != nil {
		t.Fatal(err)
	}
	// Only the types that the plan changes: the document of the change set.
	only := &netdoc.Document{Version: 1, Network: doc.Network, Groups: doc.Groups, Memberships: doc.Memberships,
		Policy: doc.Policy}
	out, err := netdoc.Write(only)
	if err != nil {
		t.Fatal(err)
	}
	return out, p.Operations
}

// TestDocumentCheck (plan 43 §8.2, §8.3): ProposeChangeSet version 3 with a document: the state after the operations
// is the document; the document is checked (the hash, version 3, the canonical form, the types of the operations);
// the last document of each type is recorded; the devices of a group stay; replace withdraws the older proposals.
func TestDocumentCheck(t *testing.T) {
	n := documentState(t)
	doc, list := docPlan(t, n, nil)

	// The refusals.
	data, _ := n.docProposal(n.owner, list, doc, true, 2, nil)
	wantReject(t, n.apply(data), "version 3")
	data, _ = n.docProposal(n.owner, list, doc, true, 3, func(p *raftv1.ProposeChangeSet) {
		p.Document = append([]byte("# a comment\n"), p.GetDocument()...)
	})
	wantReject(t, n.apply(data), "another hash")
	extra := append(append([]*raftv1.Operation{}, list...), ops(&raftv1.CreateUser{Id: "usr_01M9ZZZZZZZZZZZZZZZZZZZZZZ",
		Login: "eve", DisplayName: "Eve"})...)
	data, _ = n.docProposal(n.owner, extra, doc, true, 3, nil)
	wantReject(t, n.apply(data), "not an operation of the object types")
	// The operations do not make the document (the membership is missing).
	var short []*raftv1.Operation
	for _, op := range list {
		if op.GetSetGroupMembers() == nil {
			short = append(short, op)
		}
	}
	data, _ = n.docProposal(n.owner, short, doc, true, 3, nil)
	wantReject(t, n.apply(data), "not the document")

	// The owner device is a member of web (as a device): it stays a member after the document of web.
	var web string
	_ = n.db.QueryRow(`SELECT id FROM groups WHERE name = 'web'`).Scan(&web)
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetGroupMembers{GroupId: web,
		DeviceIds: []string{n.owner.device}}), v2{stepUp: true})))
	doc, list = docPlan(t, n, func(d *netdoc.Document) { d.Memberships["web"] = []string{n.ownerLogin(t)} })

	// A proposal that waits, then the same document with replace: the first is withdrawn; the approval of the second
	// checks the document again and applies it.
	data, first := n.docProposal(n.owner, list, doc, false, 3, nil)
	mustApply(t, n.apply(data))
	data, second := n.docProposal(n.owner, list, doc, false, 3, func(p *raftv1.ProposeChangeSet) { p.Replace = true })
	mustApply(t, n.apply(data))
	if n.state(first) != "rejected" || n.state(second) != "proposed" {
		t.Fatalf("replace: %s %s", n.state(first), n.state(second))
	}
	n.approveDoc(t, second)
	if n.state(second) != "applied" {
		t.Fatalf("the approval: %s", n.state(second))
	}
	got, _ := ExportDocument(ctx, n.db, []string{netdoc.TypeGroups, netdoc.TypeMemberships, netdoc.TypePolicy})
	b, _ := netdoc.Write(got)
	if string(b) != string(doc) {
		t.Errorf("the state is not the document:\n%s\n---\n%s", doc, b)
	}
	var devices int
	_ = n.db.QueryRow(`SELECT count(*) FROM device_groups WHERE group_id = ? AND device_id = ?`, web, n.owner.device).Scan(&devices)
	if devices != 1 {
		t.Error("the document removed the device member of web")
	}
	rows, _ := n.db.Query(`SELECT type, origin FROM config_documents ORDER BY type`)
	var recorded []string
	for rows.Next() {
		var typ, origin string
		_ = rows.Scan(&typ, &origin)
		recorded = append(recorded, typ+" "+origin)
	}
	rows.Close()
	if strings.Join(recorded, ",") != "groups config: test,memberships config: test,policy config: test" {
		t.Errorf("the recorded documents: %v", recorded)
	}
}

// TestDocumentWithoutGate: while a node lacks check/config-document, a change set of a document is refused.
func TestDocumentWithoutGate(t *testing.T) {
	n := newAdminNet(t) // the gates are a ratchet: the old node comes before enableAll
	var old []string
	for _, f := range Features() {
		if f != featureConfigDocument {
			old = append(old, f)
		}
	}
	key, _, _ := sign.GenerateEd25519()
	n.exec(`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state,
		created_ms) SELECT 'nod_old01', network_id, 'old', 'nonvoter', '10.87.0.243', 'fd00::243', ?, randomblob(32), 0,
		'active', created_ms FROM nodes LIMIT 1`, key.Public().Key)
	mustApply(t, n.apply(n.nodeCommand(key, "nod_old01", raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: "nod_old01", BinaryVersion: "0.39.2", Features: old})))
	n.enableAll()
	doc, list := docPlan(t, n, func(d *netdoc.Document) {
		p := "allow from group:db to group:db tcp/5432\n"
		d.Policy = &p
	})
	data, _ := n.docProposal(n.owner, list, doc, true, 3, nil)
	wantReject(t, n.apply(data), "release 0.40")
}

// TestDeletionRisk (plan 43 §5.1): in a change set of a document, a deletion makes it at least medium; five or more
// deletions, or the deletion of all objects of a type, make it high. A change set without a document keeps its class.
func TestDeletionRisk(t *testing.T) {
	n := documentState(t)
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.dnsRecord(name, "A", "10.87.0.4"+string(rune('0'+len(name))))),
			v2{stepUp: true})))
	}
	risk := func(edit func(*netdoc.Document), document bool) (Risk, []string) {
		t.Helper()
		_, list := docPlan(t, n, func(d *netdoc.Document) {
			d.Groups, d.Memberships, d.Policy = nil, nil, nil // only the change of edit
			edit(d)
		})
		var rv *Review
		var err error
		if document {
			rv, err = PreviewDocument(ctx, n.db, n.owner.user, list, n.now)
		} else {
			rv, err = Preview(ctx, n.db, n.owner.user, list, n.now)
		}
		if err != nil {
			t.Fatal(err)
		}
		return rv.Risk, rv.Warnings
	}
	keep := func(names ...string) func(*netdoc.Document) {
		return func(d *netdoc.Document) {
			var out []netdoc.DNSRecord
			for _, r := range d.DNS.Records {
				if slices.Contains(names, r.Name) {
					out = append(out, r)
				}
			}
			d.DNS.Records = out
		}
	}
	if r, w := risk(keep("gitlab", "a", "b", "c", "d"), true); r != RiskMedium || !strings.Contains(strings.Join(w, ";"), "deletes 1") {
		t.Errorf("one deletion: %v %v", r, w)
	}
	if r, _ := risk(keep("gitlab"), true); r != RiskHigh {
		t.Errorf("five deletions: %v", r)
	}
	if r, w := risk(keep(), true); r != RiskHigh || !strings.Contains(strings.Join(w, ";"), "all objects of dns") {
		t.Errorf("all records: %v %v", r, w)
	}
	if r, _ := risk(keep(), false); r == RiskHigh {
		t.Errorf("without a document: %v", r)
	}
	// A member that goes is a deletion.
	_, list := docPlan(t, n, func(d *netdoc.Document) {
		d.Groups, d.Policy = nil, nil
		d.Memberships = map[string][]string{"staff": {}, "web": {}}
	})
	if rv, err := PreviewDocument(ctx, n.db, n.owner.user, list, n.now); err != nil || rv.Risk < RiskMedium {
		t.Errorf("a member goes: %v %v", rv, err)
	}
}

// TestConfigDrift (plan 43 §5.2): after a document, the type has no drift; a change in a frontend is drift, with its
// lines and its revision; a type without a document has no entry.
func TestConfigDrift(t *testing.T) {
	n := documentState(t)
	doc, list := docPlan(t, n, nil)
	data, id := n.docProposal(n.owner, list, doc, false, 3, nil)
	mustApply(t, n.apply(data))
	n.approveDoc(t, id)
	d, err := Drift(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 3 || d[0].Type != netdoc.TypePolicy || d[0].Drifted || d[0].Origin != "config: test" {
		t.Fatalf("after the document: %+v", d)
	}
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(n.group("ops")), v2{stepUp: true})))
	d, err = Drift(ctx, n.db, []string{netdoc.TypeGroups, netdoc.TypeDNS})
	if err != nil {
		t.Fatal(err)
	}
	if len(d) != 1 || !d[0].Drifted || strings.Join(d[0].Lines, ";") != "+ group ops" || len(d[0].Revisions) != 1 ||
		d[0].Revisions[0].Author != n.ownerLogin(t) {
		t.Errorf("after a change in a frontend: %+v", d)
	}
}

// TestDocumentGroupLimits (plan 68 §4.10, plan 43): the limits of a group are in the document: the export, the plan
// (SetIdleLimit of the group, also of a new group of the same document) and the check of a proposal of a document.
func TestDocumentGroupLimits(t *testing.T) {
	n := documentState(t)
	n.password(n.owner.user)
	eight, fourteen := netdoc.Duration(8*hour), netdoc.Duration(14*day)
	doc, list := docPlan(t, n, func(d *netdoc.Document) {
		d.Groups["db"] = netdoc.Group{Description: "the databases", Confirm: &eight}
		staff := d.Groups["staff"]
		staff.Idle = &fourteen
		d.Groups["staff"] = staff
	})
	limits := 0
	for _, op := range list {
		if l := op.GetSetIdleLimit(); l != nil {
			limits++
		}
	}
	if limits != 2 {
		t.Fatalf("the plan has %d SetIdleLimit: %v", limits, list)
	}
	data, id := n.docProposal(n.owner, list, doc, false, 3, nil)
	mustApply(t, n.apply(data))
	n.approveDoc(t, id)
	got, err := ExportDocument(ctx, n.db, []string{netdoc.TypeGroups})
	if err != nil {
		t.Fatal(err)
	}
	if db, staff := got.Groups["db"], got.Groups["staff"]; db.Confirm == nil || *db.Confirm != eight || db.Idle != nil ||
		staff.Idle == nil || *staff.Idle != fourteen || staff.Confirm != nil {
		t.Errorf("the export: %+v %+v", db, staff)
	}
	out, _ := netdoc.Write(got)
	if !strings.Contains(string(out), "  db:\n    description: the databases\n    confirm: 8h\n") {
		t.Errorf("the written document:\n%s", out)
	}
	if d := n.idle(n.owner.device); d.ConfirmLayer != "group:db" || d.IdleLayer != "group:staff" {
		t.Errorf("the limits of the owner: %+v", d)
	}
}
