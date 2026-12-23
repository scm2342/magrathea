package fsm

import (
	"bytes"
	"math"
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestDebugGrantLimits3 (plan 65 §5, questions 556 and 559): the new limits of a debug grant need the gate
// check/admin-session (the text of the generator version 3); the end of the grant is a date in the limits (not the
// validity of the acceptance); a grant with a session without an end, or without the end by the user, is critical; a
// session without an end gets no scope logs and lasts until the end of the grant.
func TestDebugGrantLimits3(t *testing.T) {
	put := func(id string, g *signv1.DebugGrant, edit func(*raftv1.PutDocument)) []*raftv1.Operation {
		p := &raftv1.PutDocument{DocumentId: id, Type: consent.TypeDebugGrant, Title: "Help desk", Target: "network",
			DebugGrant: g}
		if edit != nil {
			edit(p)
		}
		return ops(p)
	}
	noEnd := func() *signv1.DebugGrant {
		return &signv1.DebugGrant{NoSessionEnd: true, NoUserEnd: true, Scopes: []string{"network", "state"}}
	}

	t.Run("older node", func(t *testing.T) {
		n := newAdminNet(t)
		node := n.f.manifest.GetNodes()[0].GetId()
		older := slices.DeleteFunc(Features(), func(f string) bool { return f == featureAdminSession })
		mustApply(t, n.apply(n.report(n.f.node, node, &raftv1.ReportNodeVersion{NodeId: node, BinaryVersion: "0.52.1",
			Features: older})))
		wantReject(t, n.apply(n.changeSet(n.owner, put(newID(t, ids.Document, n.f.now), noEnd(), nil), nil)),
			"release 0.53")
		// The version 2: the validity of the acceptance stays (S-191), the acceptance has its end.
		id := newID(t, ids.Document, n.f.now)
		mustApply(t, n.apply(n.changeSet(n.owner, put(id, &signv1.DebugGrant{Scopes: []string{"state"}},
			func(p *raftv1.PutDocument) { p.AcceptValidMs = 30 * 86400_000 }), nil)))
		d, err := DocumentByHash(ctx, n.db, id, nil)
		if err != nil || d.GetGenerator() != 2 || d.GetAcceptValidMs() != 30*86400_000 || d.GetDebugGrant().GetEndMs() != 0 {
			t.Fatalf("the document of the version 2: %v %v", d, err)
		}
		bob := n.addUser("bob")
		wantReject(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)), "not the end of the document")
		mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, n.now+30*86400_000)))
	})

	n := newAdminNet(t)
	n.enableAll()
	id := newID(t, ids.Document, n.f.now)
	for want, edit := range map[string]func(*raftv1.PutDocument){
		"no scope logs": func(p *raftv1.PutDocument) { p.DebugGrant.Scopes = []string{"logs"} },
		"in the past":   func(p *raftv1.PutDocument) { p.DebugGrant.EndMs = n.now - 1 },
		"not both": func(p *raftv1.PutDocument) {
			p.AcceptValidMs, p.DebugGrant.EndMs = 30*86400_000, n.now+86400_000
		},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, put(id, noEnd(), edit), nil)), want)
	}
	c := &changeSet{net: &network{}, apply: &apply{tx: nil}}
	if r := c.operationsRisk(put(id, noEnd(), nil)); r != RiskCritical {
		t.Errorf("the risk of a grant without the end of a session: %v", r)
	}
	if r := c.operationsRisk(put(id, &signv1.DebugGrant{Scopes: []string{"state"}}, nil)); r != RiskHigh {
		t.Errorf("the risk of a grant with the limits of today: %v", r)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, put(id, noEnd(), nil), nil)))
	d, err := DocumentByHash(ctx, n.db, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.GetGenerator() != 3 || !d.GetDebugGrant().GetNoSessionEnd() || d.GetDebugGrant().GetMaxSessionMs() != 0 ||
		d.GetAcceptValidMs() != 0 || consent.CheckGrantText(d) != nil {
		t.Fatalf("the document: %v", d)
	}

	// The device accepts (the end of the acceptance is 0: the end is in the limits); a session without an end.
	bob := n.addUser("bob")
	dev := bob.device
	mustApply(t, n.apply(n.grant(bob, bob.key, id, d.GetHash(), "accept", n.now, 0)))
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDebugSession{DeviceId: dev, UntilMs: math.MaxInt64,
		Scopes: []string{"logs"}}), nil)), "scope logs")
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDebugSession{DeviceId: dev, UntilMs: math.MaxInt64,
		Scopes: []string{"network"}}), nil)))

	// Question 561: the open sessions of the admins under a grant of the version 3, for the statements of the voters.
	got, err := AdminSessions(ctx, n.db, n.now+1)
	if err != nil || len(got) != 1 || got[0].GetDeviceId() != dev || got[0].GetUntilMs() != math.MaxInt64 ||
		got[0].GetStartMs() == 0 || strings.Join(got[0].GetScopes(), ",") != "network" ||
		!bytes.Equal(got[0].GetGrantHash(), d.GetHash()) {
		t.Fatalf("the sessions of the admins: %v %v", got, err)
	}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.SetDebugSession{DeviceId: dev}), nil)))
	if got, err := AdminSessions(ctx, n.db, n.now+1); err != nil || len(got) != 0 {
		t.Fatalf("after the end: %v %v", got, err)
	}
}
