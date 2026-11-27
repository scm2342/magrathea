package fsm

import (
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/policy"
)

// TestReservedAny (F19 of the security review of 0.11.0): Nebula reads the group any as each host. With the
// feature gate, any is not a group name and not a login, and group:any of an older group matches nothing; without
// it, the old result (the same on each node).
func TestReservedAny(t *testing.T) {
	n := newAdminNet(t)
	g := n.group("any")
	policyAny := &raftv1.SetPolicy{Text: "allow from group:any to any tcp/22\n"}
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g,
		&raftv1.SetGroupMembers{GroupId: g.Id, DeviceIds: []string{n.owner.device}}), nil)))
	wildcard := func(e *policy.Effects) bool {
		return slices.ContainsFunc(e.Added, func(g policy.Grant) bool { return g.Principal == "group:any" })
	}
	rv, err := Preview(ctx, n.db, n.owner.user, ops(policyAny), n.now)
	if err != nil {
		t.Fatal(err)
	}
	if !wildcard(rv.Effects) {
		t.Fatalf("without the gate, the old output: %v", rv.Effects.Added)
	}

	n.enableAll()
	if rv, err = Preview(ctx, n.db, n.owner.user, ops(policyAny), n.now); err != nil {
		t.Fatal(err)
	}
	if wildcard(rv.Effects) || !slices.ContainsFunc(rv.Warnings, func(w string) bool { return strings.Contains(w, "group:any") && strings.Contains(w, "reserved") }) {
		t.Fatalf("with the gate: %v %v", rv.Effects.Added, rv.Warnings)
	}
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateGroup{Id: newID(t, ids.Group, n.f.now), Name: "any"}), nil)),
		"reserved")
	wantReject(t, n.apply(n.changeSet(n.owner, ops(&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "any",
		DisplayName: "x"}), nil)), "reserved")
}
