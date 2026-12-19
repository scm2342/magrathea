package fsm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/sign"
)

// extra is an extra name with the source service of the namespace ns.
func extra(name, ns string) *raftv1.K8SExtraName {
	return &raftv1.K8SExtraName{Name: name, SourceKind: "service", SourceNamespace: ns, SourceObject: "gw"}
}

// route is an extra name from the HTTPRoute ns/r.
func route(name, ns string) *raftv1.K8SExtraName {
	return &raftv1.K8SExtraName{Name: name, SourceKind: "route", SourceNamespace: ns, SourceObject: "HTTPRoute/r"}
}

// results returns the result of each extra name: "name result reason" sorted.
func (n *k8sNet) results() string {
	n.t.Helper()
	list, err := column(ctx, n.db, `SELECT trim(name || ' ' || result || ' ' || reason) FROM k8s_name_results ORDER BY name`)
	if err != nil {
		n.t.Fatal(err)
	}
	return strings.Join(list, ", ")
}

// namesCluster is a cluster with the namespaces tools (the default kind, short names *.tools and wiki), web (short
// names *.apps, zone names shop.web) and the free label apps.
func (n *k8sNet) namesCluster() *raftv1.PutK8SCluster {
	k := n.cluster()
	k.FreeLabels = []string{"apps"}
	k.Namespaces = []*raftv1.K8SNamespace{
		{Namespace: "tools", GroupIds: []string{n.dbGroup}, ShortNames: []string{"*.tools", "gitlab*", "wiki"}},
		{Namespace: "web", ShortNames: []string{"*.apps"}, ZoneNames: []string{"shop.web"}},
	}
	return k
}

// TestK8sNamesScope: the name space below the cluster label, the names elsewhere in the zone, the result of each name
// (plan 59 §3.6, §3.7).
func TestK8sNamesScope(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{
		extra("a.tools.prod", "web"),   // the label of the namespace tools: only tools
		extra("alice", "web"),          // a login
		extra("deep.x.prod", "web"),    // another label: only one label
		extra("gitlab", "web"),         // directly in the zone, not in zone_names: waits
		extra("home.alice", "web"),     // below a login
		extra("prod", "web"),           // the cluster label itself
		extra("shop.apps.prod", "web"), // a free label with the pattern *.apps
		extra("shop.web", "web"),       // zone_names of the namespace
		extra("w*.apps.prod", "web"),   // a wildcard (step b)
		extra("wiki.prod", "tools"),    // the source namespace of a service name is the namespace of the Service
	}
	mustApply(t, n.apply(n.request(op, gw)))
	// S-460: a name directly in the zone without a pattern waits; the result does not tell that alice is a login.
	want := "a.tools.prod refused NameNotPermitted, alice waiting NamePending, deep.x.prod refused " +
		"NameNotPermitted, gitlab waiting NamePending, home.alice waiting NamePending, prod refused " +
		"NameNotPermitted, shop.apps.prod applied, shop.web applied, w*.apps.prod refused NameNotPermitted, wiki.prod " +
		"refused NameNotPermitted"
	if got := n.results(); got != want {
		t.Errorf("results\n%s\nwant\n%s", got, want)
	}
	if got := n.names(); got != "gw.web.prod template, shop.apps.prod extra, shop.web extra" {
		t.Errorf("names %q", got)
	}
	// The label of the namespace tools is for tools; the device name of a proxy is not free.
	tools := n.service(k.Id, "tools", "gitlab")
	tools.Names = []*raftv1.K8SExtraName{extra("a.tools.prod", "tools"), extra("gw.web.prod", "tools"),
		extra("shop.apps.prod", "tools"), extra("wiki.prod", "tools")}
	mustApply(t, n.apply(n.request(op, tools)))
	if got := n.results(); !strings.Contains(got, "a.tools.prod applied") || !strings.Contains(got, "wiki.prod applied") ||
		!strings.Contains(got, "gw.web.prod refused NameNotPermitted") {
		t.Errorf("results of tools %q", got)
	}
	var r string
	if err := n.db.QueryRow(`SELECT result || ' ' || reason FROM k8s_name_results WHERE publication_id = ? AND name =
		'shop.apps.prod'`, tools.Id).Scan(&r); err != nil || r != "refused NameNotPermitted" {
		t.Errorf("shop.apps.prod of tools: %q, %v (tools has no pattern *.apps)", r, err)
	}
	// A name of another publication: a conflict.
	tools.Names = append(tools.Names, extra("x.tools.prod", "tools"))
	mustApply(t, n.apply(n.request(op, tools)))
	other := n.service(k.Id, "tools", "other")
	other.Names = []*raftv1.K8SExtraName{extra("x.tools.prod", "tools")}
	mustApply(t, n.apply(n.request(op, other)))
	if err := n.db.QueryRow(`SELECT result || ' ' || reason FROM k8s_name_results WHERE publication_id = ?`,
		other.Id).Scan(&r); err != nil || r != "refused NameConflict" {
		t.Errorf("a name of another publication: %q, %v", r, err)
	}
	// The first label of shop.web is reserved: no login, but an admin record can share it.
	wantReject(t, n.applyV2(ops(&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "web",
		DisplayName: "web"})), "first label of the name of a Kubernetes Service")
	mustApply(t, n.applyV2(ops(n.dnsRecord("cms.web", "A", "10.0.0.3"))))
	wantReject(t, n.applyV2(ops(n.dnsRecord("shop.web", "A", "10.0.0.3"))), "name of a Kubernetes Service")
	// A name of one label owns its label: not above an admin record.
	gw.Names = append(gw.Names, extra("web", "web"))
	slices.SortFunc(gw.Names, func(a, b *raftv1.K8SExtraName) int { return strings.Compare(a.GetName(), b.GetName()) })
	k.ZoneNames = []string{"web"}
	mustApply(t, n.putCluster(k))
	mustApply(t, n.apply(n.request(op, gw)))
	if err := n.db.QueryRow(`SELECT result || ' ' || reason FROM k8s_name_results WHERE name = 'web'`).Scan(&r); err != nil ||
		r != "refused NameConflict" {
		t.Errorf("a name above an admin record: %q, %v", r, err)
	}
}

// TestK8sNamesApproval: a waiting name is one request for each source namespace; the approval is for the name and the
// source namespace; the removal needs no approval (plan 59 §3.6, §3.7).
func TestK8sNamesApproval(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	k.GatewayApi = "on"
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra("gitlab", "web"), route("wiki", "tools")}
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.results(); got != "gitlab waiting NamePending, wiki waiting NamePending" {
		t.Fatalf("results %q", got)
	}
	if n.count(`SELECT count(*) FROM k8s_pending_names WHERE publication_id = ?`, gw.Id) != 2 {
		t.Fatal("not one waiting request for each source namespace")
	}
	// The approval of the names of tools: the operation is the waiting request.
	waiting := proto.Clone(gw).(*raftv1.PublishService)
	waiting.Names = []*raftv1.K8SExtraName{route("wiki", "tools")}
	rv, err := Preview(ctx, n.db, n.owner.user, ops(waiting), n.now)
	if err != nil {
		t.Fatalf("the review: %v", err)
	}
	if !strings.Contains(strings.Join(rv.Warnings, "\n"), "wiki (from the route tools/HTTPRoute/r)") {
		t.Errorf("the review %q", rv.Warnings)
	}
	mustApply(t, n.applyV2(ops(waiting)))
	if got := n.results(); got != "gitlab waiting NamePending, wiki applied" {
		t.Errorf("after the approval: %q", got)
	}
	// The approval is for the source namespace: wiki from web waits.
	gw.Names = []*raftv1.K8SExtraName{extra("gitlab", "web"), route("wiki", "tools")}
	mustApply(t, n.apply(n.request(op, gw)))
	other := n.service(k.Id, "web", "gw2")
	other.Names = []*raftv1.K8SExtraName{extra("wiki2", "web")}
	mustApply(t, n.apply(n.request(op, other)))
	// The removal of a name needs no approval; the approval goes with the last request for it.
	gw.Names = []*raftv1.K8SExtraName{extra("gitlab", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	if strings.Contains(n.names(), "wiki extra") || n.count(`SELECT count(*) FROM k8s_name_approvals`) != 0 {
		t.Errorf("after the removal: %q, %d approvals", n.names(), n.count(`SELECT count(*) FROM k8s_name_approvals`))
	}
	gw.Names = []*raftv1.K8SExtraName{extra("gitlab", "web"), route("wiki", "tools")}
	mustApply(t, n.apply(n.request(op, gw)))
	if !strings.Contains(n.results(), "wiki waiting") {
		t.Errorf("a removed approval stays: %q", n.results())
	}
	// A wrong request is not an approval.
	bad := proto.Clone(waiting).(*raftv1.PublishService)
	bad.Names = []*raftv1.K8SExtraName{route("wiki3", "tools")}
	wantReject(t, n.applyV2(ops(bad)), "not equal to the request")
}

// TestK8sNamesGatewayAPI: the source route needs gateway_api on; the change to off removes the names (plan 59 §3.4).
func TestK8sNamesGatewayAPI(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{route("a.apps.prod", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.results(); got != "a.apps.prod refused NameNotPermitted" {
		t.Errorf("gateway_api off: %q", got)
	}
	k.GatewayApi = "on"
	mustApply(t, n.putCluster(k))
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.results(); got != "a.apps.prod applied" {
		t.Errorf("gateway_api on: %q", got)
	}
	k.GatewayApi = "off"
	mustApply(t, n.putCluster(k))
	if strings.Contains(n.names(), "a.apps.prod") || n.results() != "a.apps.prod refused NameNotPermitted" {
		t.Errorf("after off: %q, %q", n.names(), n.results())
	}
	// A smaller scope removes the names that it refuses, without an approval.
	k.GatewayApi = "on"
	mustApply(t, n.putCluster(k))
	mustApply(t, n.apply(n.request(op, gw)))
	k.Namespaces[1].ShortNames = nil
	mustApply(t, n.putCluster(k))
	if strings.Contains(n.names(), "a.apps.prod") {
		t.Errorf("a smaller scope keeps %q", n.names())
	}
}

// TestK8sNamesKinds: the kinds of a namespace entry and the source namespace of a Service (plan 59 §3.2).
func TestK8sNamesKinds(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	k.GatewayApi = "on"
	k.Namespaces = append([]*raftv1.K8SNamespace{{Namespace: "envoy", Kind: "controller"}}, k.Namespaces...)
	k.Namespaces = append(k.Namespaces, &raftv1.K8SNamespace{Namespace: "zteam", Kind: "routes",
		ShortNames: []string{"*.apps"}})
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	// A namespace of the kind routes publishes no Service; its routes give names.
	wantReject(t, n.apply(n.request(op, n.service(k.Id, "zteam", "x"))), "only gives the names of its routes")
	// A Service of the controller namespace needs the namespace of its Gateway, of the kind services.
	gw := n.service(k.Id, "envoy", "envoy-tools-gw")
	wantReject(t, n.apply(n.request(op, gw)), "GatewayRequired")
	gw.SourceNamespace = "zteam"
	wantReject(t, n.apply(n.request(op, gw)), "not a namespace of the kind services")
	gw.SourceNamespace = "tools"
	gw.Groups = []string{"db"} // the groups of tools
	gw.Names = []*raftv1.K8SExtraName{extra("a.tools.prod", "tools"), extra("b.tools.prod", "envoy"),
		route("t.apps.prod", "zteam")}
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.results(); got != "a.tools.prod applied, b.tools.prod refused NameNotPermitted, t.apps.prod applied" {
		t.Errorf("results %q", got)
	}
	// A Service outside a controller namespace has no other source namespace.
	web := n.service(k.Id, "web", "gw")
	web.SourceNamespace = "tools"
	wantReject(t, n.apply(n.request(op, web)), "only a Service of a controller namespace")
	// The fields of the cluster: a controller entry has no names; a free label is not a namespace; a short name is not
	// the label of another namespace.
	for want, edit := range map[string]func(*raftv1.PutK8SCluster){
		"controller namespace": func(k *raftv1.PutK8SCluster) { k.Namespaces[0].ShortNames = []string{"a"} },
		"is the name of a namespace": func(k *raftv1.PutK8SCluster) {
			k.FreeLabels = []string{"apps", "tools"}
		},
		"gateway_api": func(k *raftv1.PutK8SCluster) { k.GatewayApi = "yes" },
		"kind":        func(k *raftv1.PutK8SCluster) { k.Namespaces[1].Kind = "x" },
		"max_names":   func(k *raftv1.PutK8SCluster) { k.MaxNames = 10001 },
	} {
		c := proto.Clone(k).(*raftv1.PutK8SCluster)
		edit(c)
		wantReject(t, n.putCluster(c), want)
	}
	legacy := n.service(k.Id, "tools", "legacy")
	legacy.ShortName = "web"
	k.Namespaces[1].ShortNames = append([]string{"*.tools"}, "gitlab*", "web", "wiki")
	mustApply(t, n.putCluster(k))
	wantReject(t, n.apply(n.request(op, legacy)), "NameNotPermitted")
	// The undo of the cluster has the fields of release 0.51.
	if u := n.lastUndo(); len(u) != 1 || u[0].GetPutK8SCluster().GetGatewayApi() != "on" {
		t.Errorf("the undo %v", u)
	}
}

// TestK8sNamesLimits: the limit of a source namespace and of the cluster; the names that the publication has come
// first (plan 59 §3.1).
func TestK8sNamesLimits(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	k.MaxNames = 3
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra("c.apps.prod", "web"), extra("d.apps.prod", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	gw.Names = []*raftv1.K8SExtraName{extra("a.apps.prod", "web"), extra("b.apps.prod", "web"),
		extra("c.apps.prod", "web"), extra("d.apps.prod", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.results(); got != "a.apps.prod applied, b.apps.prod refused LimitReached, c.apps.prod applied, "+
		"d.apps.prod applied" {
		t.Errorf("the cluster limit: %q", got)
	}
	k.MaxNames = 0 // the default 500
	mustApply(t, n.putCluster(k))
	var names []*raftv1.K8SExtraName
	for i := range maxK8sNamesPerSource + 1 {
		names = append(names, extra(fmt.Sprintf("n%03d.apps.prod", i), "web"))
	}
	gw.Names = names
	mustApply(t, n.apply(n.request(op, gw)))
	if n.count(`SELECT count(*) FROM k8s_name_results WHERE reason = 'LimitReached'`) != 1 ||
		n.count(`SELECT count(*) FROM k8s_name_results WHERE name = 'n064.apps.prod' AND reason = 'LimitReached'`) != 1 {
		t.Errorf("the limit of a source namespace: %q", n.results())
	}
}

// TestK8sNamesGate: the fields of release 0.51 need the gate k8s/names.
func TestK8sNamesGate(t *testing.T) {
	n := &k8sNet{adminNet: newAdminNet(t), pubs: map[string]string{}}
	var old []string
	for _, f := range Features() {
		if f != featureK8sNames {
			old = append(old, f)
		}
	}
	key, _, _ := sign.GenerateEd25519()
	n.exec(`INSERT INTO nodes (id, network_id, name, role, ip4, ip6, api_pubkey, tls_spki_hash, credentials, state,
		created_ms) SELECT 'nod_old01', network_id, 'old', 'nonvoter', '10.87.0.243', 'fd00::243', ?, randomblob(32), 0,
		'active', created_ms FROM nodes LIMIT 1`, key.Public().Key)
	mustApply(t, n.apply(n.nodeCommand(key, "nod_old01", raftv1.CommandType_COMMAND_TYPE_REPORT_NODE_VERSION,
		&raftv1.ReportNodeVersion{NodeId: "nod_old01", BinaryVersion: "0.50.0", Features: old})))
	n.enableAll()
	g, db := n.group("k8s-prod"), n.group("db")
	p := n.profile("k8s-prod", g.Id)
	p.Flags, p.StrictOutbound = nil, true
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, db, p), nil)))
	n.prof, n.profGroup, n.dbGroup = p.Id, g.Id, db.Id
	tk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n.tokenKey = tk
	wantReject(t, n.putCluster(n.namesCluster()), "release 0.51")
	k := n.cluster()
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	s := n.service(k.Id, "tools", "gitlab")
	s.Names = []*raftv1.K8SExtraName{extra("gitlab", "tools")}
	wantReject(t, n.apply(n.request(op, s)), "release 0.51")
	// The old rules stay: a short name of one label.
	s.Names, s.ShortName = nil, "gitlab"
	mustApply(t, n.apply(n.request(op, s)))
	// Plan 59 §8: a document with a key of the names is refused (the older node does not know the key).
	cur, err := ExportDocument(ctx, n.db, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy := "# no rule\n"
	x := cur.K8sClusters["prod"]
	x.GatewayAPI = "on"
	doc, err := netdoc.Write(&netdoc.Document{Version: 1, Network: cur.Network, Policy: &policy,
		K8sClusters: map[string]netdoc.K8sCluster{"prod": x}})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := n.docProposal(n.owner, ops(&raftv1.SetPolicy{Text: policy}), doc, true, 3, nil)
	wantReject(t, n.apply(data), "release 0.51")
}

// TestK8sNamesApprovalWithdrawn: the unpublish of an admin withdraws the approvals of the publication; an approval of a
// namespace that left the scope goes (S-455).
func TestK8sNamesApprovalWithdrawn(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra("gitlab", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	mustApply(t, n.applyV2(ops(gw)))
	if got := n.results(); got != "gitlab applied" {
		t.Fatalf("after the approval: %q", got)
	}
	// The admin removes the publication: the approval goes with it.
	mustApply(t, n.applyV2(ops(&raftv1.UnpublishService{PublicationId: gw.Id})))
	if got := n.count(`SELECT count(*) FROM k8s_name_approvals`); got != 0 {
		t.Errorf("%d approvals after the unpublish of an admin", got)
	}
	evil := n.service(k.Id, "web", "evil")
	evil.Names = []*raftv1.K8SExtraName{extra("gitlab", "web")}
	mustApply(t, n.apply(n.request(op, evil)))
	if got := n.results(); got != "gitlab waiting NamePending" {
		t.Errorf("another Service after the unpublish: %q (want waiting)", got)
	}
	// The namespace web leaves the scope: the publication goes, and its approval too.
	mustApply(t, n.applyV2(ops(evil)))
	if got := n.results(); got != "gitlab applied" {
		t.Fatalf("after the second approval: %q", got)
	}
	tools := k.Namespaces[0]
	k.Namespaces = k.Namespaces[:1]
	mustApply(t, n.putCluster(k))
	if got := n.count(`SELECT count(*) FROM k8s_name_approvals`); got != 0 {
		t.Errorf("%d approvals after the namespace left the scope", got)
	}
	k.Namespaces = []*raftv1.K8SNamespace{tools, {Namespace: "web", ShortNames: []string{"*.apps"}}}
	mustApply(t, n.putCluster(k))
	evil = n.service(k.Id, "web", "evil")
	evil.Names = []*raftv1.K8SExtraName{extra("gitlab", "web")}
	mustApply(t, n.apply(n.request(op, evil)))
	if got := n.results(); got != "gitlab waiting NamePending" {
		t.Errorf("after the namespace came back: %q (want waiting)", got)
	}
}

// addProfilePeer adds the WireGuard peer printer of the profile guests (plan 58): its name is printer.<zone>.
func (n *k8sNet) addProfilePeer() {
	t := n.t
	day := int64(24 * time.Hour / time.Millisecond)
	home := &raftv1.PutWireGuardBridge{Id: newID(t, ids.WireGuardBridge, n.f.now), Name: "home",
		DeviceId: n.owner.device, Endpoint: "vpn.example.org:51820"}
	g := n.group("guests")
	p := n.profile("guests", g.Id)
	mustApply(t, n.apply(n.changeSet(n.owner, ops(
		&raftv1.SetWireGuardRanges{Cidr4: "10.99.0.0/16", Cidr6: "fd99::/48"},
		&raftv1.SetWireGuardGate{MaxLifetimeMs: 30 * day, PeersPerUser: 3}, home, g, p), nil)))
	mustApply(t, n.apply(n.changeSet(n.owner, ops(&raftv1.AddWireGuardPeer{Id: newID(t, ids.WireGuardPeer, n.f.now),
		BridgeId: home.Id, Name: "printer", OwnerProfileId: p.Id, PublicKey: wgKey(1)}), nil)))
}

// TestK8sNamesPeerName: no name of a Service at or below the name of a WireGuard peer, also not with a pattern or an
// approval; no cluster label with the name of a peer (S-456).
func TestK8sNamesPeerName(t *testing.T) {
	n := newK8sNet(t)
	n.addProfilePeer()
	// A cluster label.
	c := n.cluster()
	c.Name = "printer"
	if res := n.putCluster(c); !strings.Contains(res.Reason, "WireGuard peer") {
		t.Errorf("a cluster label with the name of a WireGuard peer: %q", res.Reason)
		mustApply(t, n.applyV2(ops(&raftv1.RemoveK8SCluster{ClusterId: c.Id})))
	}
	k := n.namesCluster()
	k.ZoneNames = []string{"*", "*.*"}
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	// The zone name of a Service of plan 56.
	old := n.service(k.Id, "tools", "old")
	old.ZoneName = "printer"
	if res := n.apply(n.request(op, old)); !strings.Contains(res.Reason, "NameConflict") {
		t.Errorf("the zone name of a WireGuard peer: %q", res.Reason)
		mustApply(t, n.applyV2(ops(&raftv1.UnpublishService{PublicationId: old.Id})))
	}
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra("*.printer", "web"), extra("printer", "web"), extra("x.printer", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.results(); got != "*.printer waiting NamePending, printer refused NameNotPermitted, "+
		"x.printer refused NameNotPermitted" {
		t.Errorf("the names at or below a WireGuard peer: %q", got)
	}
	// The approval of an admin does not change it.
	gw.Names = []*raftv1.K8SExtraName{extra("*.printer", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	_ = n.applyV2(ops(gw)) // nothing waits: a rejection
	if got := n.results(); got != "*.printer refused NameNotPermitted" {
		t.Errorf("the wildcard below a WireGuard peer after an approval: %q", got)
	}
}

// TestK8sNamesLongName: an extra name whose full name in the zone is longer than 253 characters is refused at once
// (NameTooLong): the agent of a host would refuse the record (S-457).
func TestK8sNamesLongName(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	k.ZoneNames = []string{"*.*.*.*"}
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	var zoneName string
	if err := n.db.QueryRow(`SELECT dns_zone FROM networks`).Scan(&zoneName); err != nil {
		t.Fatal(err)
	}
	l := strings.Repeat("a", 63)
	fits := l + "." + l + "." + l + "." + strings.Repeat("b", 253-3*64-1-len(zoneName)) // 253 with the zone
	long := l + "." + l + "." + l + "." + strings.Repeat("c", 58)                       // 250 without the zone
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra(fits, "web"), extra(long, "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.resultOf(gw.Id, fits); got != "applied" {
		t.Errorf("a name of 253 characters with the zone: %q", got)
	}
	if got := n.resultOf(gw.Id, long); got != "refused NameTooLong" {
		t.Errorf("a name of %d characters with the zone: %q", len(long)+1+len(zoneName), got)
	}
}

// TestK8sNamesOwnName: an extra name that is a name of the same publication (the name of the template) is applied
// without a second row; it does not refuse the request (S-459, plan 59 §3.1).
func TestK8sNamesOwnName(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	k.GatewayApi = "on"
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	// The default name of the Service in its own annotation.
	s := n.service(k.Id, "tools", "gitlab")
	s.Names = []*raftv1.K8SExtraName{extra("gitlab.tools.prod", "tools")}
	if res := n.apply(n.request(op, s)); res.Rejected() {
		t.Fatalf("the own default name refuses the request: %s", res.Reason)
	}
	if got := n.resultOf(s.Id, "gitlab.tools.prod"); got != "applied" {
		t.Errorf("the own default name: %q", got)
	}
	// A route of another namespace gives the name of the template of a shared gateway: the other names stay.
	k.NameTemplate = "{ns}-{svc}"
	k.Namespaces[0].ShortNames = []string{"*"}
	mustApply(t, n.putCluster(k))
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra("shop.apps.prod", "web"), route("web-gw.prod", "tools")}
	if res := n.apply(n.request(op, gw)); res.Rejected() {
		t.Fatalf("one name of a route of tools refuses the request of web/gw: %s", res.Reason)
	}
	if got := n.resultOf(gw.Id, "shop.apps.prod"); got != "applied" {
		t.Errorf("the other name: %q", got)
	}
	if got := n.count(`SELECT count(*) FROM k8s_names WHERE name = 'web-gw.prod'`); got != 1 {
		t.Errorf("%d rows of the name of the template", got)
	}
}

// TestK8sNamesNeutralResult: a name elsewhere in the zone without a pattern and without an approval waits, also when a
// login has it; the checks of the owners are at the approval (S-460).
func TestK8sNamesNeutralResult(t *testing.T) {
	n := newK8sNet(t)
	k := n.namesCluster()
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	gw := n.service(k.Id, "web", "gw")
	gw.Names = []*raftv1.K8SExtraName{extra("*.alice", "web"), extra("alice", "web"), extra("gitlab", "web"),
		extra("x.alice", "web")}
	mustApply(t, n.apply(n.request(op, gw)))
	if got := n.results(); got != "*.alice waiting NamePending, alice waiting NamePending, gitlab waiting NamePending, "+
		"x.alice waiting NamePending" {
		t.Errorf("before the approval: %q", got)
	}
	mustApply(t, n.applyV2(ops(gw)))
	if got := n.results(); got != "*.alice refused NameNotPermitted, alice refused NameNotPermitted, gitlab applied, "+
		"x.alice refused NameNotPermitted" {
		t.Errorf("after the approval: %q", got)
	}
	if got := n.count(`SELECT count(*) FROM k8s_name_approvals`); got != 1 {
		t.Errorf("%d approvals: only gitlab keeps its approval", got)
	}
}
