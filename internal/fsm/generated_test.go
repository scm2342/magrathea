package fsm

import (
	"slices"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestGeneratedDocuments (release 0.40, plan 47 step c): the guest document (required, with an end), the end of
// display of an announcement, the privacy notice from the settings (a change of a setting is a new version, with the
// warning of the review), one document of each generated type, and the notice before the full tunnel only for the
// devices of a required exit offer.
func TestGeneratedDocuments(t *testing.T) {
	n := newAdminNet(t)
	put := func(typ string, edit func(*raftv1.PutDocument)) (*raftv1.PutDocument, []*raftv1.Operation) {
		p := &raftv1.PutDocument{DocumentId: newID(t, ids.Document, n.f.now), Type: typ, Title: "T " + typ, Text: "Own.",
			Target: "network"}
		if edit != nil {
			edit(p)
		}
		return p, ops(p)
	}
	_, g := put(consent.TypeGuest, func(p *raftv1.PutDocument) { p.Required, p.AcceptValidMs = true, 30*86400_000 })
	wantReject(t, n.apply(n.changeSet(n.owner, g, nil)), "")
	n.enableAll()
	bob := n.addUser("bob")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnableDeviceFeature{Feature: DeviceFeatureConsent}), nil)))

	// The guest document: required, with an end.
	for want, edit := range map[string]func(*raftv1.PutDocument){
		"guest document is required": func(p *raftv1.PutDocument) { p.AcceptValidMs = 30 * 86400_000 },
		"end of the acceptance":      func(p *raftv1.PutDocument) { p.Required = true },
	} {
		_, o := put(consent.TypeGuest, edit)
		wantReject(t, n.apply(n.changeSet(n.owner, o, nil)), want)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, g, nil)))

	// The end of display: only an announcement that is not required; after it, the user does not see it.
	_, o := put(DocumentTypeTerms, func(p *raftv1.PutDocument) { p.DisplayUntilMs = n.now + 3600_000 })
	wantReject(t, n.apply(n.changeSet(n.owner, o, nil)), "end of display")
	ann, o := put(DocumentTypeAnnouncement, func(p *raftv1.PutDocument) { p.DisplayUntilMs = n.now + 3600_000 })
	mustApply(t, n.apply(n.changeSet(n.owner, o, nil)))
	own := func(now int64) []string {
		ds, err := OwnDocuments(ctx, n.db, bob.device, now)
		if err != nil {
			t.Fatal(err)
		}
		var types []string
		for _, d := range ds {
			if d.GetDocumentId() == ann.DocumentId {
				types = append(types, "shown-announcement")
			}
			types = append(types, d.GetType())
		}
		return types
	}
	if got := own(n.now); !slices.Contains(got, "shown-announcement") {
		t.Errorf("the announcement before its end: %v", got)
	}
	if got := own(n.now + 2*3600_000); slices.Contains(got, "shown-announcement") {
		t.Errorf("the announcement after its end: %v", got)
	}

	// The privacy notice: the own text, then the text of the settings; a change of a setting is a new version.
	// A required generated document needs the device feature of the frontends that check its hash.
	_, o = put(consent.TypePrivacy, func(p *raftv1.PutDocument) { p.Required = true })
	wantReject(t, n.apply(n.changeSet(n.owner, o, nil)), DeviceFeatureConsentGenerated)
	priv, o := put(consent.TypePrivacy, nil)
	mustApply(t, n.apply(n.changeSet(n.owner, o, nil)))
	d, err := DocumentByHash(ctx, n.db, priv.DocumentId, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(d.GetText(), "Own.\n\nWhat this network records") || !strings.Contains(d.GetText(), "(setting: presence, on)") ||
		d.GetGenerator() != consent.PrivacyGenerator || d.GetOwnText() != "Own." {
		t.Fatalf("the privacy notice:\n%s", d.GetText())
	}
	if string(consent.DocumentHash(n.f.payload.GetNetworkId(), d)) != string(d.GetHash()) {
		t.Fatal("the hash of the generated version")
	}
	_, o = put(consent.TypePrivacy, nil)
	wantReject(t, n.apply(n.changeSet(n.owner, o, nil)), "has a privacy document")
	rv, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetPresence{On: false}), n.now)
	if err != nil || !slices.ContainsFunc(rv.Warnings, func(w string) bool { return strings.Contains(w, "privacy document") }) {
		t.Errorf("the review: %v %v", rv, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetPresence{On: false}), nil)))
	d2, _ := DocumentByHash(ctx, n.db, priv.DocumentId, nil)
	if d2.GetVersion() != 2 || !strings.Contains(d2.GetText(), "(setting: presence, off)") {
		t.Fatalf("after presence off: version %d\n%s", d2.GetVersion(), d2.GetText())
	}
	// A change that the text does not name makes no new version.
	mustApply(t, n.apply(n.changeSet(n.owner, ops(n.group("misc")), nil)))
	if d3, _ := DocumentByHash(ctx, n.db, priv.DocumentId, nil); d3.GetVersion() != 2 {
		t.Errorf("a new version without a change of the text: %d", d3.GetVersion())
	}

	// The notice before the full tunnel: only for the devices of a required exit offer.
	exit, o := put(consent.TypeExitNotice, func(p *raftv1.PutDocument) { p.Text = "" })
	mustApply(t, n.apply(n.changeSet(n.owner, o, nil)))
	if got := own(n.now); slices.Contains(got, consent.TypeExitNotice) {
		t.Errorf("the exit notice without a required offer: %v", got)
	}
	eu := &raftv1.PutExitNode{Id: newID(t, ids.ExitNode, n.f.now), Name: "eu-1", DeviceId: n.owner.device}
	grp := n.group("remote")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(eu, grp, &raftv1.SetGroupMembers{GroupId: grp.Id, UserIds: []string{bob.user}},
		&raftv1.SetExitOffer{TargetKind: "group", TargetId: grp.Id, Mode: "required", KillSwitch: "on",
			ExitNodeIds: []string{eu.Id}}), nil)))
	if got := own(n.now); !slices.Contains(got, consent.TypeExitNotice) {
		t.Errorf("the exit notice for a device of a required offer: %v", got)
	}
	if got, _ := OwnDocuments(ctx, n.db, n.owner.device, n.now); slices.ContainsFunc(got, func(w *apiv1.WaitingDocument) bool {
		return w.GetDocumentId() == exit.DocumentId
	}) {
		t.Error("the exit notice for a device without a required offer")
	}
	ed, _ := DocumentByHash(ctx, n.db, exit.DocumentId, nil)
	if !strings.Contains(ed.GetText(), "group:remote: through the exit node eu-1; the kill switch is on") || ed.GetVersion() != 2 {
		t.Errorf("the exit notice (version %d):\n%s", ed.GetVersion(), ed.GetText())
	}
}
