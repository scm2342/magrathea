package fsm

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/devfeature"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// TestIdentityStrictWorkload (plan 77 §4.6, ADR-0104 item 4): identity: strict of a workload class needs the gate
// services/identity-cert and the option identity; the review says what the instances learn; WorkloadClassOf and the
// undo have it. In the mode certificate the review counts the rows of the instances with the capability; a class that
// becomes strict over the limit is refused.
func TestIdentityStrictWorkload(t *testing.T) {
	defer func(m int) { MaxIdentityCallers = m }(MaxIdentityCallers)
	MaxIdentityCallers = 2000
	t.Run("before the gate", func(t *testing.T) {
		n := newWorkloadNet(t)
		n.exec(`DELETE FROM enabled_features WHERE feature = ?`, featureIdentityCert)
		n.oldNode(featureIdentityCert)
		w := n.class()
		w.Identity, w.IdentityStrict = true, true
		wantReject(t, n.applyV2(ops(w)), "identity: strict needs all server nodes with the feature "+
			featureIdentityCert)
	})
	n := newWorkloadNet(t)
	w := n.class()
	w.IdentityStrict = true
	wantReject(t, n.applyV2(ops(w)), "identity: strict needs the option identity")
	w.Identity = true
	rv, err := Preview(ctx, n.db, n.owner.user, ops(w, &raftv1.SetPolicy{Text: "allow from any to group:app tcp/80\n"}),
		n.now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rv.Warnings, "\n"), "the workload class app: the host learns the logins, the "+
		"devices and the keys of each source") {
		t.Errorf("the review text of identity: strict: %q", rv.Warnings)
	}
	mustApply(t, n.applyV2(ops(w, &raftv1.SetPolicy{Text: "allow from any to group:app tcp/80\n"})))
	if got, err := WorkloadClassOf(ctx, n.db, w.Id); err != nil || !got.GetIdentityStrict() {
		t.Fatalf("WorkloadClassOf: %v %v", got, err)
	}
	w.IdentityStrict = false
	mustApply(t, n.applyV2(ops(w)))
	if u := n.lastUndo(); len(u) != 1 || !u[0].GetPutWorkloadClass().GetIdentityStrict() {
		t.Errorf("the undo of the change: %v", u)
	}
	var strict bool
	if err := n.db.QueryRow(`SELECT identity_strict FROM workload_classes WHERE id = ?`, w.Id).Scan(&strict); err != nil ||
		strict {
		t.Fatalf("the column identity_strict after off: %v %v", strict, err)
	}

	// The mode certificate: the instances report the capability, after the warm-up. More callers than rows.
	for _, u := range []string{"bob", "carol"} {
		n.addUserV2(u)
	}
	a := n.instance(w.Id, "a", "memory", n.now, n.now+3600_000)
	n.instance(w.Id, "b", "memory", n.now, n.now+3600_000)
	c := identityCallerCount(t, n.adminNet)
	n.exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings, posture, features)
		SELECT i.device_id, ?, ?, 1, 0, x'', ? FROM workload_instances i`, n.netID(), n.nodeID(),
		devfeature.ServiceIdentityCert)
	n.exec(`UPDATE networks SET identity_cert_from_ms = 1`)
	s, err := compileState(ctx, n.db, n.netID())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := statemodel.LoadCallerKeys(ctx, n.db)
	if err != nil {
		t.Fatal(err)
	}
	modes, err := loadIdentityModes(ctx, n.db, n.netID(), n.now, keys)
	if err != nil {
		t.Fatal(err)
	}
	list, err := identityCallers(ctx, n.db, n.netID(), s, modes)
	if err != nil || len(list) != 1 {
		t.Fatalf("the callers: %+v %v", list, err)
	}
	if list[0].n >= c {
		t.Errorf("the mode certificate counts %d, the table %d: want fewer rows than callers", list[0].n, c)
	}
	// An instance without the capability gets the table: the class counts the table.
	n.exec(`UPDATE device_postures SET features = '' WHERE device_id = ?`, a)
	if list, err = identityCallers(ctx, n.db, n.netID(), s, modes); err != nil || list[0].n != c {
		t.Errorf("an instance without the capability: %+v %v, want %d", list, err, c)
	}
	n.exec(`UPDATE device_postures SET features = ? WHERE device_id = ?`, devfeature.ServiceIdentityCert, a)

	// Over the limit in the table: the class that becomes strict is refused; not strict: only the warning.
	MaxIdentityCallers = c - 1
	w.IdentityStrict = true
	wantReject(t, n.applyV2(ops(w)), "identity: strict with")
	w.IdentityStrict = false
	mustApply(t, n.applyV2(ops(w)))
}

// TestIdentityStrictK8s (plan 77 §4.6): identity_strict of a namespace entry: names or patterns as identity, only with
// the field identity and the gate services/identity-cert; K8sClusterOf and the publication have it. The review of a
// strict publication refuses it over the limit; in the mode certificate the review counts the rows and does not refuse.
func TestIdentityStrictK8s(t *testing.T) {
	defer func(m int) { MaxIdentityCallers = m }(MaxIdentityCallers)
	MaxIdentityCallers = 2000
	n := newK8sNet(t)
	k := n.cluster()
	k.Namespaces[0].Identity = []string{"gitlab*"}
	for _, c := range []struct {
		identity, strict []string
		want             string
	}{
		{nil, []string{"gitlab"}, "needs the field identity"},
		{[]string{"gitlab*"}, []string{"wiki", "gitlab"}, "must be sorted"},
		{[]string{"gitlab*"}, []string{"Git"}, "(a-z, 0-9, '-', '*')"},
	} {
		bad := proto.Clone(k).(*raftv1.PutK8SCluster)
		bad.Namespaces[0].Identity, bad.Namespaces[0].IdentityStrict = c.identity, c.strict
		wantReject(t, n.putCluster(bad), c.want)
	}
	strict := proto.Clone(k).(*raftv1.PutK8SCluster)
	strict.Namespaces[0].IdentityStrict = []string{"gitlab"}
	rv, err := Preview(ctx, n.db, n.owner.user, ops(strict), n.now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(rv.Warnings, "\n"), "the Services gitlab: the host learns the logins, the "+
		"devices and the keys of each source") {
		t.Errorf("the review text: %q", rv.Warnings)
	}
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	gitlab, dev := n.enrolledProxy(op, k.Id, "gitlab")
	for _, u := range []string{"bob", "carol"} { // more callers than rows
		n.addUserV2(u)
	}
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\n"})))
	n.exec(`INSERT INTO device_postures (device_id, network_id, node_id, reported_ms, custom_settings, posture, features)
		VALUES (?, ?, ?, 1, 0, x'', ?)`, dev, n.netID(), n.nodeID(), devfeature.ServiceIdentitySigned+"\n"+
		devfeature.ServiceIdentityCert)
	keys, err := statemodel.LoadCallerKeys(ctx, n.db)
	if err != nil {
		t.Fatal(err)
	}
	count := func() (int, string) {
		t.Helper()
		pubs, err := K8sIdentityPublications(ctx, n.db, n.netID())
		if err != nil || len(pubs) != 1 {
			t.Fatalf("the publications: %+v %v", pubs, err)
		}
		s, err := compileState(ctx, n.db, n.netID())
		if err != nil {
			t.Fatal(err)
		}
		modes, err := loadIdentityModes(ctx, n.db, n.netID(), n.now, keys)
		if err != nil {
			t.Fatal(err)
		}
		c, m, err := k8sIdentityCallers(ctx, n.db, pubs, s, modes)
		if err != nil {
			t.Fatal(err)
		}
		return c[gitlab], m[gitlab]
	}
	table, mode := count()
	if mode != "table" || table == 0 {
		t.Fatalf("before the warm-up: %d %q", table, mode)
	}
	n.exec(`UPDATE networks SET identity_cert_from_ms = 1`)
	rows, mode := count()
	if mode != "certificate" || rows >= table {
		t.Fatalf("the mode certificate: %d rows (the table %d), %q", rows, table, mode)
	}

	// The mode certificate: the policy adds callers, but no rows (the table would be over the limit): no refusal.
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: ""})))
	MaxIdentityCallers = table - 1
	if _, err := Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\n"}),
		n.now); err != nil {
		t.Fatalf("the mode certificate: %v", err)
	}
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\n"})))
	// The Service becomes strict: the table, over the limit: refused.
	MaxIdentityCallers = table - 1
	wantReject(t, n.putCluster(strict), "identity: strict with")
	MaxIdentityCallers = 2000
	mustApply(t, n.putCluster(strict))
	if got, err := K8sClusterOf(ctx, n.db, k.Id); err != nil ||
		!slices.Equal(got.GetNamespaces()[0].GetIdentityStrict(), []string{"gitlab"}) {
		t.Errorf("K8sClusterOf: %v %v", got, err)
	}
	if _, mode := count(); mode != "strict" {
		t.Errorf("the mode of a strict publication: %q", mode)
	}
	// A strict publication over the limit: a change that adds callers is refused.
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: ""})))
	MaxIdentityCallers = table - 1
	wantReject(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\n"})),
		"identity: strict with")
	// Off: the undo has the field.
	MaxIdentityCallers = 2000
	mustApply(t, n.putCluster(k))
	if u := n.lastUndo(); len(u) != 1 || !slices.Equal(u[0].GetPutK8SCluster().GetNamespaces()[0].GetIdentityStrict(),
		[]string{"gitlab"}) {
		t.Errorf("the undo %v", u)
	}

	t.Run("before the gate", func(t *testing.T) {
		n := newK8sNet(t)
		n.exec(`DELETE FROM enabled_features WHERE feature = ?`, featureIdentityCert)
		n.oldNode(featureIdentityCert)
		k := n.cluster()
		k.Namespaces[0].Identity, k.Namespaces[0].IdentityStrict = []string{"gitlab*"}, []string{"gitlab"}
		wantReject(t, n.putCluster(k), "identity: strict needs all server nodes with the feature "+
			featureIdentityCert)
	})
}
