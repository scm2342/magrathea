package fsm

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/statemodel"
	"google.golang.org/protobuf/proto"
)

// enrolledProxy publishes the Service tools/<svc> with the group db, and enrolls its proxy with a voter-signed
// entitlement. It returns the publication and the device of the proxy.
func (n *k8sNet) enrolledProxy(op *operator, cluster, svc string) (pub, device string) {
	n.t.Helper()
	s := n.service(cluster, "tools", svc)
	s.Groups = []string{"db"}
	mustApply(n.t, n.apply(n.request(op, s)))
	e, err := statemodel.Entitlement(ctx, n.db, s.Id)
	if err != nil {
		n.t.Fatal(err)
	}
	signed := proto.Clone(e).(*raftv1.Entitlement)
	signed.VoterId, signed.TimeMs, signed.ValidUntilMs = n.nodeID(), n.now, n.now+3600_000
	mustApply(n.t, n.apply(n.entitlements(n.f.node, signed)))
	dev := newID(n.t, ids.Device, n.f.now)
	neb, sig := proxyKeys(n.t.(*testing.T))
	mustApply(n.t, n.apply(n.enrollProxy(s.Id, dev, n.proxyToken(svc, "p-"+svc, n.now), neb, sig)))
	return s.Id, dev
}

// TestK8sIdentityField (plan 66 §4, ADR-0097): the field identity of a namespace entry: names or patterns of
// Services, sorted, only of the kind services, only with the gate; in the undo; the review says what the cluster
// learns, the groups that the namespace can select and the devices now; the publications that it permits.
func TestK8sIdentityField(t *testing.T) {
	n := newK8sNet(t)
	k := n.cluster()
	k.Namespaces[0].Identity = []string{"gitlab*"}
	rv, err := Preview(ctx, n.db, n.owner.user, ops(k), n.now)
	if err != nil {
		t.Fatal(err)
	}
	want := "the namespace tools of the Kubernetes cluster prod gives the identity of the caller to the backends of " +
		"the Services gitlab*: the cluster prod learns the logins and devices of each source that the policy admits to " +
		"the groups of these Services, also after a later change of the policy; the namespace can select these " +
		"groups: db; now 0 devices in the tables of 0 publications"
	if !slices.Contains(rv.Warnings, want) {
		t.Errorf("the review %q\nwant %q", rv.Warnings, want)
	}
	mustApply(t, n.putCluster(k))
	var stored string
	if err := n.db.QueryRow(`SELECT identity FROM k8s_namespaces WHERE namespace = 'tools'`).Scan(&stored); err != nil ||
		stored != "gitlab*" {
		t.Fatalf("the stored field %q, %v", stored, err)
	}
	if got, err := K8sClusterOf(ctx, n.db, k.Id); err != nil || !slices.Equal(got.GetNamespaces()[0].GetIdentity(),
		[]string{"gitlab*"}) {
		t.Errorf("K8sClusterOf %v, %v", got, err)
	}
	for _, c := range []struct {
		identity []string
		kind     string
		want     string
	}{
		{[]string{"wiki", "gitlab"}, "", "sorted"},
		{[]string{"gitlab", "gitlab"}, "", "sorted"},
		{[]string{"Git"}, "", "(a-z, 0-9, '-', '*')"},
		{[]string{"gitlab"}, "routes", "only for a namespace of the kind services"},
	} {
		bad := proto.Clone(k).(*raftv1.PutK8SCluster)
		bad.Namespaces[0].Identity, bad.Namespaces[0].Kind = c.identity, c.kind
		wantReject(t, n.putCluster(bad), c.want)
	}

	// The publications that it permits: the Service names that match, with the device name of the proxy.
	op := n.newOperator(k.Id)
	gitlab, dev := n.enrolledProxy(op, k.Id, "gitlab")
	mustApply(t, n.apply(n.request(op, n.service(k.Id, "tools", "wiki"))))
	pubs, err := K8sIdentityPublications(ctx, n.db, n.f.payload.GetNetworkId())
	if err != nil || len(pubs) != 1 || pubs[0].ID != gitlab || pubs[0].Device != dev ||
		pubs[0].ProxyName != "gitlab.tools.prod" || pubs[0].Cluster != "prod" {
		t.Fatalf("the permitted publications %+v, %v", pubs, err)
	}

	// The callers: the rules to the groups of the proxy and to any; the review counts the devices.
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\n"})))
	rv, err = Preview(ctx, n.db, n.owner.user, ops(k), n.now)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(rv.Warnings, func(w string) bool {
		return strings.Contains(w, "groups: db; now ") && !strings.Contains(w, "now 0 devices") &&
			strings.HasSuffix(w, "in the tables of 1 publications")
	}) {
		t.Errorf("the review with callers %q", rv.Warnings)
	}

	// The limit (no cut): a change that gives the publication more callers than the limit is refused; a change that
	// does not add callers stays possible.
	defer func(m int) { MaxIdentityCallers = m }(MaxIdentityCallers)
	MaxIdentityCallers = 0
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5433\n"})))
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: ""})))
	wantReject(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\n"})),
		"more than the limit 0")
	// ADR-0104 item 9: at 80 % of the limit or more, a warning.
	MaxIdentityCallers = 2000
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\n"})))
	s, err := compileState(ctx, n.db, n.netID())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := statemodel.LoadCallerKeys(ctx, n.db)
	if err != nil {
		t.Fatal(err)
	}
	counts, _, err := k8sIdentityCallers(ctx, n.db, pubs, s, &identityModes{keys: keys})
	if err != nil || counts[gitlab] == 0 {
		t.Fatalf("the callers: %v %v", counts, err)
	}
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: ""})))
	MaxIdentityCallers = counts[gitlab]
	rv, err = Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\n"}),
		n.now)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(rv.Warnings, fmt.Sprintf("the identity of the caller of the Service tools/gitlab of the "+
		"Kubernetes cluster prod: %d callers, 100 %% of the limit %d (with more callers, the host gets no table, and "+
		"each caller is unknown)", counts[gitlab], counts[gitlab])) {
		t.Errorf("the review near the limit: %q", rv.Warnings)
	}
	MaxIdentityCallers = 2000

	// Off: the undo has the field.
	k.Namespaces[0].Identity = nil
	mustApply(t, n.putCluster(k))
	if u := n.lastUndo(); len(u) != 1 || !slices.Equal(u[0].GetPutK8SCluster().GetNamespaces()[0].GetIdentity(),
		[]string{"gitlab*"}) {
		t.Errorf("the undo %v", u)
	}
	if pubs, err := K8sIdentityPublications(ctx, n.db, n.f.payload.GetNetworkId()); err != nil || len(pubs) != 0 {
		t.Errorf("the permitted publications after off: %+v, %v", pubs, err)
	}
}

// TestK8sIdentityWithoutGate: with a server node that does not know k8s/identity, the field is refused; a cluster
// without it stays possible.
func TestK8sIdentityWithoutGate(t *testing.T) {
	n := newK8sNet(t)
	n.exec(`DELETE FROM enabled_features WHERE feature = ?`, FeatureK8sIdentity)
	n.oldNode(FeatureK8sIdentity)
	k := n.cluster()
	k.Namespaces[0].Identity = []string{"gitlab"}
	wantReject(t, n.putCluster(k), "the feature k8s/identity")
	k.Namespaces[0].Identity = nil
	mustApply(t, n.putCluster(k))
}
