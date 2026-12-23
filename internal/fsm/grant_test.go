package fsm

import (
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// grant is a RECORD_GRANT of the device of p (accepter device), signed by key, at the time ms.
func (n *adminNet) grant(p party, key sign.Signer, doc string, hash []byte, action string, ms, end int64) []byte {
	n.t.Helper()
	acc := &signv1.Acceptance{Version: 1, NetworkId: n.f.payload.GetNetworkId(), DocumentId: doc, Hash: hash, UserId: p.user,
		DeviceId: p.device, TimeMs: ms, Action: action, Accepter: consent.AccepterDevice, EndMs: end}
	signed, err := sign.SignMessage(sign.PurposeConsent, acc, key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_RECORD_GRANT, &raftv1.RecordGrant{Acceptance: signed})
}

// TestDebugGrant (release 0.40, plan 47 §6.1, ADR-0077): the document (only owners, the limits, the text, the hash,
// one grant, never required), the acceptance of the device (its key, the current version, the end), operation 54 for
// a device of a user in the limits, the pause after the end by the user, the withdrawal, a new version and the
// retirement.
func TestDebugGrant(t *testing.T) {
	n := newAdminNet(t)
	id := newID(t, ids.Document, n.f.now)
	put := func(edit func(*raftv1.PutDocument)) []*raftv1.Operation {
		p := &raftv1.PutDocument{DocumentId: id, Type: consent.TypeDebugGrant, Title: "Debug sessions of the help desk",
			Text: "The help desk can look at your device.", Target: "network", AcceptValidMs: 30 * 86400_000,
			DebugGrant: &signv1.DebugGrant{MaxSessionMs: 3600_000, Scopes: []string{"state", "network"}, PauseMs: 2 * 3600_000}}
		if edit != nil {
			edit(p)
		}
		return ops(p)
	}
	// Before the gate: refused (a node of an older release does not know the kind grant).
	wantReject(t, n.apply(n.changeSet(n.owner, put(nil), nil)), "")
	n.enableAll()
	admin := n.addUser("carol", "admin")
	bob := n.addUser("bob")
	wantReject(t, n.apply(n.changeSet(admin, put(nil), nil)), "role")
	for want, edit := range map[string]func(*raftv1.PutDocument){
		// Plan 65 §6 (question 548): required only with the device feature device/debug-grant (TestRequiredDebugGrant).
		DeviceFeatureDebugGrant: func(p *raftv1.PutDocument) { p.Required = true },
		"at most 8760h":         func(p *raftv1.PutDocument) { p.AcceptValidMs = 400 * 86400_000 },
		"longest session":       func(p *raftv1.PutDocument) { p.DebugGrant.MaxSessionMs = 25 * 3600_000 },
		"the pause":             func(p *raftv1.PutDocument) { p.DebugGrant.PauseMs = 60_000 },
		"scope \"files\"":       func(p *raftv1.PutDocument) { p.DebugGrant.Scopes = []string{"files"} },
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, put(edit), nil)), want)
	}
	// The limits in a document of another type.
	wantReject(t, n.apply(n.changeSet(n.owner, put(func(p *raftv1.PutDocument) { p.Type = DocumentTypeTerms }), nil)),
		"limits of a debug grant")
	// The risk class and the approver role owner.
	c := &changeSet{net: &network{}, apply: &apply{tx: nil}}
	if r := c.operationsRisk(put(nil)); r != RiskHigh {
		t.Errorf("the risk of a debug grant: %v", r)
	}
	if on, err := ownerOperation(ctx, nil, "", put(nil)[0]); err != nil || !on {
		t.Errorf("the approver role owner: %v %v", on, err)
	}
	// S-489 (SR-2026-12-23): required in PutDocument is critical, as SetDocumentRequired on a debug grant.
	if r := c.operationsRisk(put(func(p *raftv1.PutDocument) { p.Required = true })); r != RiskCritical {
		t.Errorf("the risk of a required debug grant: %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, put(nil), nil)))
	d, err := DocumentByHash(ctx, n.db, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.GetKind() != consent.KindGrant || d.GetGenerator() != consent.DebugGrantGenerator ||
		strings.Join(d.GetDebugGrant().GetScopes(), ",") != "network,state" || d.GetDebugGrant().GetMcp() ||
		!strings.HasPrefix(d.GetText(), "The help desk can look at your device.\n\n") || consent.CheckGrantText(d) != nil {
		t.Fatalf("the document: %v", d)
	}
	if string(consent.DocumentHash(n.f.payload.GetNetworkId(), d)) != string(d.GetHash()) {
		t.Fatal("the hash does not cover the version with the limits")
	}
	// One debug grant in the network; required only with the device feature (plan 65 §6), "enforce now" only when
	// required.
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: newID(t, ids.Document, n.f.now),
		Type: consent.TypeDebugGrant, Title: "Second", Target: "network"}), nil)), "has a debug grant")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDocumentRequired{DocumentId: id, Required: true}), nil)),
		DeviceFeatureDebugGrant)
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.EnforceDocument{DocumentId: id}), nil)), "not required")
	// The grant is not a document of the user: the acknowledgement path refuses it.
	wantReject(t, n.apply(n.consent(bob, id, d.GetHash(), "accept", n.now, nil)), "does not apply")

	start := func(edit func(*raftv1.SetDebugSession)) []byte {
		o := &raftv1.SetDebugSession{DeviceId: bob.device, UntilMs: n.now + 1800_000, Scopes: []string{"state"}}
		if edit != nil {
			edit(o)
		}
		return n.changeSet(admin, ops(o), nil)
	}
	wantReject(t, n.apply(start(nil)), "did not accept the debug grant")

	// Plan 65 §5 (R-03): the validity of 30 days is the end date of the hashed limits (the publication plus 30 days),
	// and the acceptance has no end of its own.
	if d.GetDebugGrant().GetEndMs() != n.now+30*86400_000 || d.GetAcceptValidMs() != 0 {
		t.Fatalf("the end of the grant: %d, the validity %d", d.GetDebugGrant().GetEndMs(), d.GetAcceptValidMs())
	}
	// The acceptance: the device key, the end of the document (none), the current version.
	end := int64(0)
	other, _, _ := sign.GenerateEd25519()
	wantReject(t, n.apply(n.grant(bob, other, id, d.GetHash(), "accept", n.now, end)), "signature")
	wantReject(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, n.now+30*86400_000)),
		"not the end of the document")
	wantReject(t, n.apply(n.grant(bob, bob.key, id, []byte("x"), "accept", n.now, end)), "no version")
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, end)))
	wantReject(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, end)), "not newer")
	if g, err := deviceGrant(ctx, n.db, n.f.payload.GetNetworkId(), bob.device, n.now); err != nil || g == nil {
		t.Fatalf("the grant of the device: %v %v", g, err)
	}

	// The end of an own session of the user starts no pause.
	n.now += 1000
	mustApply(t, n.apply(n.debugSession(bob.key, &raftv1.DebugSession{DeviceId: bob.device, UntilMs: n.now + 3600_000,
		Scopes: []string{"state"}, TimeMs: n.now})))
	wantReject(t, n.apply(start(nil)), "has an open debug session")
	n.now += 1000
	mustApply(t, n.apply(n.debugSession(bob.key, &raftv1.DebugSession{DeviceId: bob.device, TimeMs: n.now})))

	// Operation 54 in the limits of the grant.
	wantReject(t, n.apply(start(func(o *raftv1.SetDebugSession) { o.UntilMs = n.now + 2*3600_000 })), "at most 1 hour")
	wantReject(t, n.apply(start(func(o *raftv1.SetDebugSession) { o.Scopes = []string{"logs"} })), "scope logs")
	wantReject(t, n.apply(start(func(o *raftv1.SetDebugSession) { o.Mcp = true })), "MCP")
	mustApply(t, n.apply(start(nil)))
	var until, adminMs int64
	var by string
	if err := n.db.QueryRow(`SELECT debug_until_ms, debug_admin_user_id, debug_admin_ms FROM devices WHERE id = ?`, bob.device).
		Scan(&until, &by, &adminMs); err != nil || until == 0 || by != admin.user || adminMs == 0 {
		t.Fatalf("the session of the admin: %d %q %d %v", until, by, adminMs, err)
	}

	// The end by the user starts the pause of the grant.
	n.now += 60_000
	mustApply(t, n.apply(n.debugSession(bob.key, &raftv1.DebugSession{DeviceId: bob.device, TimeMs: n.now})))
	wantReject(t, n.apply(start(nil)), "ended a debug session")
	n.now += 2*3600_000 + 1000
	mustApply(t, n.apply(start(nil)))
	// An admin ends it (the safe direction).
	mustApply(t, n.apply(n.changeSet(admin, ops(&raftv1.SetDebugSession{DeviceId: bob.device}), nil)))
	mustApply(t, n.apply(start(nil)))

	// The withdrawal ends the session at once and refuses new ones.
	n.now += 1000
	wantReject(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "withdraw", n.now, n.now+1000)), "no end")
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "withdraw", n.now, 0)))
	if err := n.db.QueryRow(`SELECT debug_until_ms FROM devices WHERE id = ?`, bob.device).Scan(&until); err != nil || until != 0 {
		t.Fatalf("the session after the withdrawal: %d %v", until, err)
	}
	wantReject(t, n.apply(start(nil)), "did not accept")

	// A new version (larger limits): the device accepts again; an acceptance of the old version is refused.
	n.now += 1000
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)))
	mustApply(t, n.apply(n.changeSet(n.owner, put(func(p *raftv1.PutDocument) { p.DebugGrant.Scopes = []string{"state", "logs"} }), nil)))
	wantReject(t, n.apply(start(nil)), "did not accept")
	n.now += 1000
	wantReject(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)), "not the current version")
	d2, _ := DocumentByHash(ctx, n.db, id, nil)
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d2.GetHash(), "accept", n.now, 0)))
	mustApply(t, n.apply(start(func(o *raftv1.SetDebugSession) { o.Scopes = []string{"logs"} })))
	if sums, err := DocumentSummaries(ctx, n.db, false, n.now); err != nil || len(sums) != 1 || sums[0].GetAccepted() != 1 {
		t.Fatalf("the view of the admins: %v %v", sums, err)
	}

	// The retirement: only owners; the sessions under the grant end.
	wantReject(t, n.apply(n.changeSet(admin, ops(&raftv1.RetireDocument{DocumentId: id}), nil)), "role")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.RetireDocument{DocumentId: id}), nil)))
	if err := n.db.QueryRow(`SELECT debug_until_ms FROM devices WHERE id = ?`, bob.device).Scan(&until); err != nil || until != 0 {
		t.Fatalf("the session after the retirement: %d %v", until, err)
	}
	wantReject(t, n.apply(start(nil)), "did not accept")
}

// TestDebugGrantGenerator3Gate (plan 65 step b): a node writes the text of the generator version 3 only with the gate
// check/admin-session (an agent without it refuses the version); before the gate the version 2.
func TestDebugGrantGenerator3Gate(t *testing.T) {
	for _, gate := range []bool{false, true} {
		t.Run(map[bool]string{false: "older node", true: "gate"}[gate], func(t *testing.T) {
			n := newAdminNet(t)
			if gate {
				n.enableAll()
			} else {
				node := n.f.manifest.GetNodes()[0].GetId()
				older := slices.DeleteFunc(Features(), func(f string) bool { return f == featureAdminSession })
				mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node,
					BinaryVersion: "0.52.1", Features: older})))
			}
			id := newID(t, ids.Document, n.f.now)
			mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.PutDocument{DocumentId: id,
				Type: consent.TypeDebugGrant, Title: "Debug", Target: "network",
				DebugGrant: &signv1.DebugGrant{Scopes: []string{"network"}}}), nil)))
			d, err := DocumentByHash(ctx, n.db, id, nil)
			if err != nil {
				t.Fatal(err)
			}
			want := map[bool]uint32{false: 2, true: 3}[gate]
			if d.GetGenerator() != want || consent.CheckGrantText(d) != nil ||
				strings.Contains(d.GetText(), "new tunnels") != gate {
				t.Fatalf("generator %d, want %d: %q", d.GetGenerator(), want, d.GetText())
			}
		})
	}
}
