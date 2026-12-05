package fsm

import (
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/freshness"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// consentStep is a CONSENT_STEP of the node with a freshness statement for the hour of ms.
func (n *adminNet) consentStep(ms int64) []byte {
	n.t.Helper()
	var version uint64
	if err := n.db.QueryRow(`SELECT max(version) FROM manifests`).Scan(&version); err != nil {
		n.t.Fatal(err)
	}
	body, _ := freshness.Body(n.m.cfg.NetworkFingerprint, version, freshness.Hour(time.UnixMilli(ms)))
	stmt, _ := sign.Sign(sign.PurposeFreshness, body, n.f.node)
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_CONSENT_STEP, &raftv1.ConsentStep{Freshness: stmt})
}

// consent is a RECORD_CONSENT of the party for the hash, at the time ms, with a session of the party.
func (n *adminNet) consent(p party, doc string, hash []byte, action string, ms int64, edit func(*signv1.Acceptance)) []byte {
	n.t.Helper()
	acc := &signv1.Acceptance{Version: 1, NetworkId: n.f.payload.GetNetworkId(), DocumentId: doc, Hash: hash, UserId: p.user,
		DeviceId: p.device, TimeMs: ms, Action: action}
	if edit != nil {
		edit(acc)
	}
	signed, err := sign.SignMessage(sign.PurposeConsent, acc, p.key)
	if err != nil {
		n.t.Fatal(err)
	}
	sess := n.session(func(s *signv1.Session) { s.UserId, s.DeviceId = p.user, p.device }, nil)
	// As the server: the device is the signer of the envelope, the node seals it.
	payload, _ := proto.Marshal(&raftv1.RecordConsent{Acceptance: signed, Session: sess})
	n.seals++
	return sealEnvelope(n.t, &raftv1.Envelope{Version: 1, Type: raftv1.CommandType_COMMAND_TYPE_RECORD_CONSENT,
		Payload: payload, Signer: p.device}, n.nodeID(), n.now+n.seals, n.f.node)
}

// restricted reports whether the gate restricted the device.
func (n *adminNet) restricted(device string) bool {
	n.t.Helper()
	var r bool
	if err := n.db.QueryRow(`SELECT consent_restricted_ms IS NOT NULL FROM devices WHERE id = ?`, device).Scan(&r); err != nil {
		n.t.Fatal(err)
	}
	return r
}

func (n *adminNet) docHash(id string) []byte {
	n.t.Helper()
	d, err := DocumentByHash(ctx, n.db, id, nil)
	if err != nil {
		n.t.Fatal(err)
	}
	return d.GetHash()
}

// TestDocumentChecks (plan 47 §3): the checks of a document, the device feature for a required one, the risk
// classes, the versions and the hash.
func TestDocumentChecks(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	id := newID(t, ids.Document, n.f.now)
	put := func(edit func(*raftv1.PutDocument)) []*raftv1.Operation {
		p := &raftv1.PutDocument{DocumentId: id, Type: DocumentTypeTerms, Title: "Terms of use", Text: "Be nice.\n\tThanks.",
			Target: "network"}
		if edit != nil {
			edit(p)
		}
		return ops(p)
	}
	for want, edit := range map[string]func(*raftv1.PutDocument){
		"control character":   func(p *raftv1.PutDocument) { p.Text = "a\x1b[31mred" },
		"U+202E":              func(p *raftv1.PutDocument) { p.Text = "a\u202eb" },
		"title: a control":    func(p *raftv1.PutDocument) { p.Title = "two\nlines" },
		"longer than 120":     func(p *raftv1.PutDocument) { p.Title = strings.Repeat("x", 121) },
		"no group":            func(p *raftv1.PutDocument) { p.Target = "group:none" },
		"(network or group":   func(p *raftv1.PutDocument) { p.Target = "profile:x" },
		"type":                func(p *raftv1.PutDocument) { p.Type = "debug-grant" },
		"1 to 90 days":        func(p *raftv1.PutDocument) { p.GraceMs = 3600_000 },
		"1 day to 3 years":    func(p *raftv1.PutDocument) { p.AcceptValidMs = 60_000 },
		"the device feature ": func(p *raftv1.PutDocument) { p.Required = true },
	} {
		if res := n.apply(n.changeSet(n.owner, put(edit), nil)); res.Reason == "" || !strings.Contains(res.Reason, want) {
			t.Errorf("%s: %q", want, res.Reason)
		}
	}
	if r := (&changeSet{net: &network{}, apply: &apply{tx: nil}}).operationsRisk(ops(&raftv1.EnforceDocument{DocumentId: id})); r != RiskCritical {
		t.Errorf("risk of enforce: %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, put(nil), nil)))
	h1 := n.docHash(id)
	if want := DocumentHash(n.f.payload.GetNetworkId(), id, DocumentKindAcknowledgement, DocumentTypeTerms, "Terms of use",
		"Be nice.\n\tThanks.", 1); string(h1) != string(want) {
		t.Fatal("the hash of version 1")
	}
	// Only the target changes: no new version. A new text: version 2 with another hash.
	mustApply(t, n.apply(n.changeSet(n.owner, put(func(p *raftv1.PutDocument) { p.GraceMs = 2 * 86400_000 }), nil)))
	if string(n.docHash(id)) != string(h1) {
		t.Fatal("a new version without a new text")
	}
	mustApply(t, n.apply(n.changeSet(n.owner, put(func(p *raftv1.PutDocument) { p.Text = "Be very nice." }), nil)))
	if d, _ := DocumentByHash(ctx, n.db, id, nil); d.GetVersion() != 2 || string(d.GetHash()) == string(h1) {
		t.Fatalf("version 2: %v", d)
	}
	if d, err := DocumentByHash(ctx, n.db, id, h1); err != nil || d.GetVersion() != 1 || d.GetText() != "Be nice.\n\tThanks." {
		t.Fatalf("version 1 stays: %v %v", d, err)
	}
	// A required document needs device/consent in the phase enabled.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true}), nil)))
	bob := n.addUser("bob")
	wantReject(t, n.apply(n.changeSet(bob, put(nil), nil)), "role")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RetireDocument{DocumentId: id}), nil)))
	wantReject(t, n.apply(n.changeSet(n.owner, put(nil), nil)), "retired")
}

// TestConsentGate (plan 47 §4): the notice, the restriction after the grace period at the time of the voters, the
// acceptance that ends it at once, the checks of a record, the withdrawal, "enforce now" and the end of an
// acceptance.
func TestConsentGate(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), nil)))
	bob := n.addUser("bob")
	id := newID(t, ids.Document, n.f.now)
	day := int64(86400_000)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: DocumentTypeTerms, Title: "Terms",
		Text: "Rules.", Target: "network", Required: true, GraceMs: day, AcceptValidMs: 30 * day}), nil)))
	h := n.docHash(id)
	ws, err := WaitingDocuments(ctx, n.db, bob.device)
	if err != nil || len(ws) != 1 || ws[0].GetDeadlineMs() == 0 || ws[0].GetRestricted() {
		t.Fatalf("the notice: %v %v", ws, err)
	}
	// Before the deadline: no restriction; after it: restricted, only mg:restricted.
	mustApply(t, n.apply(n.consentStep(n.now+3600_000)))
	if n.restricted(bob.device) {
		t.Fatal("restricted before the deadline")
	}
	mustApply(t, n.apply(n.consentStep(n.now+2*day)))
	if !n.restricted(bob.device) || !n.restricted(n.owner.device) {
		t.Fatal("not restricted after the deadline")
	}
	wantReject(t, n.apply(n.consentStep(n.now+2*day)), "not newer")
	if g, err := statemodel.Groups(ctx, n.db, bob.device, "", bob.user, "bob", false); err != nil || len(g) != 1 || g[0] != policy.GroupRestricted {
		t.Fatalf("the groups of a restricted device: %v %v", g, err)
	}
	// The checks of a record.
	at := n.now
	wantReject(t, n.apply(n.consent(bob, id, []byte("another hash"), "accept", at, nil)), "no version")
	wantReject(t, n.apply(n.consent(bob, id, h, "accept", at, func(a *signv1.Acceptance) { a.NetworkId = "net_other" })), "network")
	wantReject(t, n.apply(n.consent(bob, id, h, "accept", at, func(a *signv1.Acceptance) { a.UserId = n.owner.user })), "not an active device")
	wantReject(t, n.apply(n.consent(bob, id, h, "maybe", at, nil)), "action")
	wantReject(t, n.apply(n.consent(bob, id, h, "accept", at+3600_000*24*30, nil)), "future")
	// Bob accepts: his device is free at once; the owner stays restricted.
	mustApply(t, n.apply(n.consent(bob, id, h, "accept", n.now, nil)))
	if n.restricted(bob.device) || !n.restricted(n.owner.device) {
		t.Fatal("the acceptance did not end the restriction of bob only")
	}
	wantReject(t, n.apply(n.consent(bob, id, h, "accept", n.now, nil)), "not newer")
	var rec []byte
	if err := n.db.QueryRow(`SELECT acceptance FROM consent_records WHERE user_id = ?`, bob.user).Scan(&rec); err != nil {
		t.Fatal(err)
	}
	signed := &signv1.Signed{}
	if err := proto.Unmarshal(rec, signed); err != nil || sign.VerifyAll(sign.PurposeConsent, signed, bob.key.Public()) != nil {
		t.Fatal("the record has no valid signature of the device")
	}
	// The withdrawal: restricted at the next step, without a grace period.
	mustApply(t, n.apply(n.consent(bob, id, h, "withdraw", n.now+1, nil)))
	mustApply(t, n.apply(n.consentStep(n.now+3*day)))
	if !n.restricted(bob.device) {
		t.Fatal("not restricted after the withdrawal")
	}
	mustApply(t, n.apply(n.consent(bob, id, h, "accept", n.now+2, nil)))
	// The end of an acceptance (30 days): the gate again, without a grace period.
	mustApply(t, n.apply(n.consentStep(n.now+31*day)))
	if !n.restricted(bob.device) {
		t.Fatal("not restricted after the end of the acceptance")
	}
	// "enforce now": a new document restricts at once; off ends the restriction.
	mustApply(t, n.apply(n.consent(bob, id, h, "accept", n.now+3, nil)))
	id2 := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id2, Type: DocumentTypeAnnouncement,
		Title: "News", Text: "Read me.", Target: "network", Required: true}), nil)))
	if n.restricted(bob.device) {
		t.Fatal("a new document restricts at once without enforce")
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnforceDocument{DocumentId: id2}), nil)))
	if !n.restricted(bob.device) {
		t.Fatal("enforce now did not restrict")
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDocumentRequired{DocumentId: id2}), nil)))
	if n.restricted(bob.device) {
		t.Fatal("still restricted after required off")
	}
	// The view of the admins.
	st, err := DocumentStatus(ctx, n.db, id, 0, n.now+5*day)
	if err != nil || len(st.GetRecords()) != 4 || len(st.GetWaiting()) != 1 || st.GetWaiting()[0].GetUserId() != n.owner.user {
		t.Fatalf("the status: %v %v", st, err)
	}
}

// FuzzDocumentText: the check of a text never panics and accepts no control character but a new line and a tab.
func FuzzDocumentText(f *testing.F) {
	f.Add("Be nice.\n\tThanks.")
	f.Add("a\x1b[2Jb")
	f.Add("a\u202eb")
	f.Fuzz(func(t *testing.T, s string) {
		if CheckDocumentText("t", s, MaxDocumentText, true) != nil {
			return
		}
		for _, r := range s {
			if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f || r == '\u202e' {
				t.Fatalf("accepted %q", s)
			}
		}
	})
}

// TestConsentRestrictedEvent (S-116, SR-2026-12-04b): a restriction by the gate is the webhook event
// consent.restricted with the restricted devices ("enforce now" and the step).
func TestConsentRestrictedEvent(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	secret := make([]byte, 80)
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.SetWebhook{Url: "https://hooks.example.com",
		SealedSecret: secret, SealedUrl: secret}), v2{stepUp: true})))
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), v2{stepUp: true})))
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: DocumentTypeTerms, Title: "T",
		Text: "R", Target: "network", Required: true}), v2{stepUp: true})))
	events := func() []string {
		rows, err := n.db.Query(`SELECT objects FROM webhook_events WHERE kind = ?`, EventConsentRestricted)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var o string
			_ = rows.Scan(&o)
			out = append(out, o)
		}
		return out
	}
	if e := events(); len(e) != 0 {
		t.Fatalf("an event before the restriction: %v", e)
	}
	mustApply(t, n.apply(n.changeSetV2(n.owner, ops(&raftv1.EnforceDocument{DocumentId: id}), v2{stepUp: true})))
	if e := events(); len(e) != 1 || !strings.Contains(e[0], n.owner.device) {
		t.Fatalf("the event of enforce now: %v", e)
	}
	mustApply(t, n.apply(n.consentStep(n.now+2*86400_000)))
	if e := events(); len(e) != 1 {
		t.Errorf("a second event without a new restriction: %v", e)
	}
}

// TestEnforceBeforeStep (S-123, SR-2026-12-04b): the step has the time of the hour of the freshness statement, which
// can be before "enforce now"; the step does not end the restriction of "enforce now".
func TestEnforceBeforeStep(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), nil)))
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: DocumentTypeTerms, Title: "T",
		Text: "R", Target: "network", Required: true}), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnforceDocument{DocumentId: id}), nil)))
	if !n.restricted(n.owner.device) {
		t.Fatal("not restricted after enforce now")
	}
	mustApply(t, n.apply(n.consentStep(n.now))) // the hour of now: before the enforcement
	if !n.restricted(n.owner.device) {
		t.Error("the step ended the restriction of enforce now")
	}
}

// TestConsentTarget (S-125, SR-2026-12-04b): an acceptance of a document that does not apply to the user is refused,
// and the records of one user for one document have a limit.
func TestConsentTarget(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	gid := newID(t, ids.Group, n.f.now)
	id := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateGroup{Id: gid, Name: "staff"}, &raftv1.PutDocument{
		DocumentId: id, Type: DocumentTypeTerms, Title: "T", Text: "R", Target: "group:staff"}), nil)))
	wantReject(t, n.apply(n.consent(n.owner, id, n.docHash(id), "accept", n.now, nil)), "does not apply")
	all := newID(t, ids.Document, n.f.now)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: all, Type: DocumentTypeTerms, Title: "A",
		Text: "R", Target: "network"}), nil)))
	h := n.docHash(all)
	for i := range maxConsentRecords {
		action := "accept"
		if i%2 == 1 {
			action = "withdraw"
		}
		mustApply(t, n.apply(n.consent(n.owner, all, h, action, n.now+int64(i), nil)))
	}
	wantReject(t, n.apply(n.consent(n.owner, all, h, "accept", n.now+maxConsentRecords, nil)), "records")
}

// TestConsentGateUpdateError (S-139, SR-2026-12-05): a failed update of the restriction is an error of the entry, not
// a panic in Apply (the result was read before the error).
func TestConsentGateUpdateError(t *testing.T) {
	n := newAdminNet(t)
	n.enableAll()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), nil)))
	id := newID(t, ids.Document, n.f.now)
	day := int64(86400_000)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id, Type: DocumentTypeTerms, Title: "T",
		Text: "R", Target: "network", Required: true, GraceMs: day}), nil)))
	if _, err := n.db.Exec(`CREATE TRIGGER fail_restrict BEFORE UPDATE OF consent_restricted_ms ON devices
		BEGIN SELECT RAISE(ABORT, 'the test fails the update'); END`); err != nil {
		t.Fatal(err)
	}
	var err error
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("a panic in Apply: %v", r)
			}
		}()
		data := n.seal(n.consentStep(n.now + 2*day))
		n.index++
		var res Result
		res, err = n.m.Apply(ctx, n.index, 1, data)
		if err == nil && res.Reason != "" {
			err = errors.New(res.Reason)
		}
	}()
	if err == nil || !strings.Contains(err.Error(), "the test fails the update") {
		t.Errorf("the step with a failed update: %v", err)
	}
}
