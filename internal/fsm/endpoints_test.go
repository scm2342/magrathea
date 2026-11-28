package fsm

import (
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
)

// TestNodeEndpoints (plan 31, question 172): new endpoints of a server node: a manifest operation (critical; the
// root signs), the checks of the endpoints, and the old endpoints stay for the overlap (node_endpoints).
func TestNodeEndpoints(t *testing.T) {
	n := newAdminNetWith(t, func(f *fixture) { f.withRoot() })
	node := n.currentManifest().GetNodes()[0]
	newEPs, newAPI := []string{"198.51.100.7:4242"}, []string{"https://198.51.100.7:4242"}
	set := func(m *signv1.Manifest) { m.Nodes[0].Endpoints, m.Nodes[0].ApiEndpoints = newEPs, newAPI }
	op := func(eps, api []string, overlap time.Duration, edit func(*signv1.Manifest)) *raftv1.SetNodeEndpoints {
		return &raftv1.SetNodeEndpoints{NodeId: node.GetId(), Endpoints: eps, ApiEndpoints: api,
			OverlapMs: overlap.Milliseconds(), Manifest: n.nextManifest(edit, n.f.root)}
	}
	week := 7 * 24 * time.Hour
	wantReject(t, n.apply(n.changeSet(n.owner, ops(op(newEPs, newAPI, week, set)), nil)), "needs a newer Magrathea")
	n.enableAll()
	if r := (&changeSet{}).operationsRisk([]*raftv1.Operation{{Op: &raftv1.Operation_SetNodeEndpoints{
		SetNodeEndpoints: op(newEPs, newAPI, week, set)}}}); r != RiskCritical {
		t.Errorf("risk %v", r)
	}
	for _, c := range []struct {
		eps, api []string
		overlap  time.Duration
		edit     func(*signv1.Manifest)
		want     string
	}{
		{nil, newAPI, week, set, "endpoint"},
		{[]string{"198.51.100.7"}, newAPI, week, set, "host:port"},
		{newEPs, []string{"http://198.51.100.7:4242"}, week, set, "https"},
		{newEPs, newAPI, 100 * 24 * time.Hour, set, "overlap"},
		{newEPs, newAPI, week, func(*signv1.Manifest) {}, "not the current manifest"},
	} {
		wantReject(t, n.apply(n.changeSet(n.owner, ops(op(c.eps, c.api, c.overlap, c.edit)), nil)), c.want)
	}
	old := node.GetEndpoints()
	mustApply(t, n.apply(n.changeSet(n.owner, ops(op(newEPs, newAPI, week, set)), nil)))
	if m := n.currentManifest().GetNodes()[0]; strings.Join(m.GetEndpoints(), " ") != newEPs[0] ||
		strings.Join(m.GetApiEndpoints(), " ") != newAPI[0] {
		t.Errorf("manifest %v %v", m.GetEndpoints(), m.GetApiEndpoints())
	}
	rows, err := n.db.Query(`SELECT endpoint, coalesce(retired_until_ms, 0) FROM node_endpoints WHERE node_id = ? ORDER BY endpoint`,
		node.GetId())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for rows.Next() {
		var e string
		var until int64
		_ = rows.Scan(&e, &until)
		got[e] = until
	}
	rows.Close()
	if got[newEPs[0]] != 0 {
		t.Errorf("the new endpoint is retired: %v", got)
	}
	for _, e := range old {
		if got[e] != n.now+week.Milliseconds() {
			t.Errorf("old endpoint %s: until %d, want %d (%v)", e, got[e], n.now+week.Milliseconds(), got)
		}
	}
}
