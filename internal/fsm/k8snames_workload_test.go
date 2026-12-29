package fsm

import (
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// TestK8sNamesWorkloadLabel (S-626): the label of a workload class is a name of the zone. No extra name of a Service
// is at or below it, no Service has it as a zone name, and a new class does not take a name of a Service.
func TestK8sNamesWorkloadLabel(t *testing.T) {
	n := newK8sNet(t)
	class := func(name string) *raftv1.PutWorkloadClass {
		g := n.group(name)
		p := n.profile(name, g.Id)
		p.Flags, p.StrictOutbound = nil, true
		mustApply(t, n.applyV2(ops(g, p)))
		return &raftv1.PutWorkloadClass{Id: newID(t, ids.WorkloadClass, n.f.now), Name: name, ProfileId: p.Id,
			MaxInstances: 10}
	}
	for _, name := range []string{"app", "bpp"} {
		mustApply(t, n.applyV2(ops(class(name))))
	}
	k := n.namesCluster()
	k.ZoneNames = []string{"*", "*.*"}
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra("*.app", "web"), extra("app", "web"), extra("x.app", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	// A wildcard elsewhere in the zone waits for an approval first (S-460); the owner checks run at the approval.
	if got := n.results(); strings.Contains(got, "applied") {
		t.Errorf("extra names at or below the label of a class: %q", got)
	}
	old := n.service(k.Id, "tools", "old")
	old.ZoneName = "bpp"
	if res := n.apply(n.request(op, old)); !res.Rejected() {
		t.Error("a Service with the label of a class as its zone name")
	}
	// The reverse: a new class with the zone name of a Service.
	gw2 := n.service(k.Id, "web", "gw2")
	gw2.ZoneName = "cpp"
	mustApply(t, n.apply(n.request(op, gw2)))
	if res := n.applyV2(ops(class("cpp"))); !res.Rejected() {
		t.Error("a class with the zone name of a Service")
	}
}
