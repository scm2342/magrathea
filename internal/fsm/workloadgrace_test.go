package fsm

import (
	"testing"
	"time"
)

// TestWorkloadMemoryGrace (S-648, SR-2026-12-29): the expiry step removes an instance with its keys in memory after
// the outage budget of the profile of the class plus one hour: the record of a renewal on a node without quorum can
// come that late. (The step has the time of the freshness statement: a full hour.)
func TestWorkloadMemoryGrace(t *testing.T) {
	n := newWorkloadNet(t)
	g := n.group("long")
	p := n.profile("long", g.Id)
	p.Flags, p.StrictOutbound = nil, true
	p.OutageBudgetMs = (6 * time.Hour).Milliseconds()
	mustApply(t, n.applyV2(ops(g, p)))
	w := n.class()
	w.ProfileId = p.Id
	mustApply(t, n.applyV2(ops(w)))
	day, hour := 24*time.Hour.Milliseconds(), time.Hour.Milliseconds()
	end := n.now + day
	mem := n.instance(w.Id, "mem", "memory", n.now, end)
	state := func() string {
		t.Helper()
		var s string
		if err := n.db.QueryRow(`SELECT state FROM devices WHERE id = ?`, mem).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	mustApply(t, n.apply(n.expiryStep(end+2*hour)))
	if state() != "active" {
		t.Fatal("the instance is removed inside the outage budget of its profile")
	}
	mustApply(t, n.apply(n.expiryStep(end+8*hour)))
	if state() != "revoked" {
		t.Errorf("after the outage budget plus one hour: %s", state())
	}
}
