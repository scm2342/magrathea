package fsm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
)

// testJWKS is a key set of one ES256 key.
func testJWKS(t testing.TB) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	b, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "kid": "k1", "crv": "P-256",
		"x": enc(raw[1:33]), "y": enc(raw[33:])}}})
	return b
}

// k8sNet is a network with a cluster profile (the group k8s-prod) and a group db for the namespace tools.
type k8sNet struct {
	*adminNet
	prof, profGroup, dbGroup string
}

func newK8sNet(t *testing.T) *k8sNet {
	t.Helper()
	n := &k8sNet{adminNet: newAdminNet(t)}
	n.enableAll()
	g, db := n.group("k8s-prod"), n.group("db")
	p := n.profile("k8s-prod", g.Id)
	p.Flags, p.StrictOutbound = nil, true
	mustApply(t, n.apply(n.changeSet(n.owner, ops(g, db, p), nil)))
	n.prof, n.profGroup, n.dbGroup = p.Id, g.Id, db.Id
	return n
}

// cluster is a valid PutK8sCluster of the cluster prod with the namespace tools (the group db and the short names
// gitlab*).
func (n *k8sNet) cluster() *raftv1.PutK8SCluster {
	return &raftv1.PutK8SCluster{Id: newID(n.t, ids.K8sCluster, n.f.now), Name: "prod", Issuer: "https://kubernetes.default.svc",
		Jwks: testJWKS(n.t), Audience: "magrathea:" + n.f.payload.GetNetworkId(), Operator: "magrathea-system/magrathea-operator",
		ProxyNamespace: "magrathea-system", ProfileId: n.prof, NameTemplate: "{svc}.{ns}", MaxServices: 100,
		Publish: "auto", ProxyKeys: "memory",
		Namespaces: []*raftv1.K8SNamespace{{Namespace: "tools", GroupIds: []string{n.dbGroup}, ShortNames: []string{"gitlab*"}}}}
}

// putCluster applies a PutK8sCluster (critical: a step-up). A rejection of the preview is the result.
func (n *k8sNet) putCluster(k *raftv1.PutK8SCluster) Result {
	return n.applyV2(ops(k))
}

// applyV2 applies a change set version 2 of the owner with a step-up, or returns the rejection of its preview.
func (n *k8sNet) applyV2(list []*raftv1.Operation) Result {
	if _, err := Preview(ctx, n.db, n.owner.user, list, n.now); err != nil {
		return Result{Reason: err.Error()}
	}
	return n.apply(n.changeSetV2(n.owner, list, v2{stepUp: true}))
}

func TestK8sClusterPut(t *testing.T) {
	n := newK8sNet(t)
	k := n.cluster()
	mustApply(t, n.putCluster(k))
	var name, ns, groups string
	if err := n.db.QueryRow(`SELECT k.name, n.namespace || ':' || n.short_names, g.group_id FROM k8s_clusters k
		JOIN k8s_namespaces n ON n.cluster_id = k.id JOIN k8s_namespace_groups g ON g.cluster_id = k.id`).Scan(&name, &ns,
		&groups); err != nil || name != "prod" || ns != "tools:gitlab*" || groups != n.dbGroup {
		t.Fatalf("cluster %s %s %s, %v", name, ns, groups, err)
	}
	if r := (&changeSet{}).operationsRisk(ops(k)); r != RiskCritical {
		t.Errorf("risk %v, want critical", r)
	}
	if u := n.lastUndo(); len(u) != 1 || u[0].GetRemoveK8SCluster().GetClusterId() != k.Id {
		t.Errorf("the undo of a new cluster %v", u)
	}
	// A change: the namespace gets a second short name; the name and the profile do not change.
	k.Namespaces[0].ShortNames = []string{"gitlab*", "wiki"}
	mustApply(t, n.putCluster(k))
	if u := n.lastUndo(); len(u) != 1 || strings.Join(u[0].GetPutK8SCluster().GetNamespaces()[0].GetShortNames(), ",") != "gitlab*" ||
		u[0].GetPutK8SCluster().GetNamespaces()[0].GetGroupIds()[0] != n.dbGroup || string(u[0].GetPutK8SCluster().GetJwks()) != string(k.Jwks) {
		t.Errorf("the undo of a change %v", u)
	}
	renamed := proto.Clone(k).(*raftv1.PutK8SCluster)
	renamed.Name = "prod2"
	wantReject(t, n.putCluster(renamed), "name of a cluster does not change")
	k.Namespaces = nil
	mustApply(t, n.putCluster(k)) // a smaller scope: no namespace
	if n.count(`SELECT count(*) FROM k8s_namespaces`) != 0 || n.count(`SELECT count(*) FROM k8s_namespace_groups`) != 0 {
		t.Error("the namespaces stay")
	}
	mustApply(t, n.applyV2(ops(&raftv1.RemoveK8SCluster{ClusterId: k.Id})))
	if n.count(`SELECT count(*) FROM k8s_clusters`) != 0 {
		t.Error("the cluster stays")
	}
}

func TestK8sClusterFields(t *testing.T) {
	n := newK8sNet(t)
	for name, c := range map[string]struct {
		edit func(*raftv1.PutK8SCluster)
		want string
	}{
		"id":              {func(k *raftv1.PutK8SCluster) { k.Id = "x" }, "cluster ID"},
		"label":           {func(k *raftv1.PutK8SCluster) { k.Name = "Prod" }, "DNS label"},
		"any":             {func(k *raftv1.PutK8SCluster) { k.Name = "any" }, "reserved"},
		"issuer":          {func(k *raftv1.PutK8SCluster) { k.Issuer = "a\nb" }, "issuer"},
		"audience":        {func(k *raftv1.PutK8SCluster) { k.Audience = "https://kubernetes.default.svc" }, "audience"},
		"audience prefix": {func(k *raftv1.PutK8SCluster) { k.Audience = "magrathea:" }, "audience"},
		"operator":        {func(k *raftv1.PutK8SCluster) { k.Operator = "magrathea-operator" }, "operator"},
		"proxy namespace": {func(k *raftv1.PutK8SCluster) { k.ProxyNamespace = "" }, "proxy namespace"},
		"template":        {func(k *raftv1.PutK8SCluster) { k.NameTemplate = "{svc}-{ns}" }, "name template"},
		"publish":         {func(k *raftv1.PutK8SCluster) { k.Publish = "" }, "publish"},
		"keys mode":       {func(k *raftv1.PutK8SCluster) { k.ProxyKeys = "disk" }, "proxy keys"},
		"max":             {func(k *raftv1.PutK8SCluster) { k.MaxServices = 0 }, "Services"},
		"zone names":      {func(k *raftv1.PutK8SCluster) { k.ZoneNames = []string{"b", "a"} }, "zone names"},
		"zone pattern":    {func(k *raftv1.PutK8SCluster) { k.ZoneNames = []string{"a.b"} }, "zone names"},
		"jwks":            {func(k *raftv1.PutK8SCluster) { k.Jwks = []byte(`{"keys":[{"kty":"oct","kid":"a"}]}`) }, "keys of the cluster"},
		"namespace":       {func(k *raftv1.PutK8SCluster) { k.Namespaces[0].Namespace = "Tools" }, "namespace"},
		"namespace order": {func(k *raftv1.PutK8SCluster) {
			k.Namespaces = append(k.Namespaces, &raftv1.K8SNamespace{Namespace: "a"})
		}, "sorted"},
		"short name": {func(k *raftv1.PutK8SCluster) { k.Namespaces[0].ShortNames = []string{"git.lab"} }, "short name"},
		"group":      {func(k *raftv1.PutK8SCluster) { k.Namespaces[0].GroupIds = []string{"grp_x"} }, "does not exist"},
		"profile":    {func(k *raftv1.PutK8SCluster) { k.ProfileId = "prf_x" }, "does not exist"},
	} {
		k := n.cluster()
		c.edit(k)
		wantReject(t, n.putCluster(k), c.want)
		if t.Failed() {
			t.Fatalf("case %s", name)
		}
	}
}

// TestK8sLabel: the cluster label is not a login, a device, a node or the label of a record, and it stays reserved
// (plan 56 §4).
func TestK8sLabel(t *testing.T) {
	n := newK8sNet(t)
	for _, taken := range []string{"owner-laptop", n.f.manifest.GetNodes()[0].GetName()} {
		k := n.cluster()
		k.Name = taken
		wantReject(t, n.putCluster(k), "PutK8sCluster: the name "+taken+" is the name of")
	}
	n.addUser("carol")
	k := n.cluster()
	k.Name = "carol"
	wantReject(t, n.putCluster(k), "login of a user")
	mustApply(t, n.applyV2(ops(n.dnsRecord("www.stage", "A", "10.0.0.1"))))
	k.Name = "stage"
	wantReject(t, n.putCluster(k), "DNS record")

	mustApply(t, n.putCluster(n.cluster()))
	wantReject(t, n.applyV2(ops(&raftv1.CreateUser{Id: newID(t, ids.User, n.f.now), Login: "prod",
		DisplayName: "p"})), "label of a Kubernetes cluster")
	wantReject(t, n.applyV2(ops(n.dnsRecord("gitlab.prod", "A", "10.0.0.2"))),
		"label of a Kubernetes cluster")
	wantReject(t, n.applyV2(ops(n.dnsRecord("prod", "A", "10.0.0.2"))),
		"label of a Kubernetes cluster")
	mustApply(t, n.applyV2(ops(n.dnsRecord("prod.www", "A", "10.0.0.2"))))
	login, err := FreeLogin(context.Background(), n.db, n.f.payload.GetNetworkId(), "prod")
	if err != nil || login != "prod-2" {
		t.Errorf("free login %q, %v", login, err)
	}
	second := n.cluster()
	wantReject(t, n.putCluster(second), "name prod is the name of another cluster")
	second.Name = "stage2"
	wantReject(t, n.putCluster(second), "profile of another cluster")
}

// TestK8sDestinationOnly: no user, other device, node, profile or policy source has a group of a cluster (plan 56
// §4, §11.1).
func TestK8sDestinationOnly(t *testing.T) {
	n := newK8sNet(t)
	alice := n.addUser("carol")
	// Before: a group that a user has, or that is a source, can not be a group of the cluster.
	mustApply(t, n.applyV2(ops(&raftv1.SetGroupMembers{GroupId: n.dbGroup, UserIds: []string{alice.user}})))
	wantReject(t, n.putCluster(n.cluster()), "the group db is a group of a Kubernetes cluster")
	mustApply(t, n.applyV2(ops(&raftv1.SetGroupMembers{GroupId: n.dbGroup})))
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from group:db to any tcp/22\n"})))
	wantReject(t, n.putCluster(n.cluster()), "group db of a Kubernetes cluster is a source")
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/22\n"})))
	mustApply(t, n.putCluster(n.cluster()))

	// After: each way to give the group is refused.
	for name, op := range map[string]any{
		"user":   &raftv1.SetGroupMembers{GroupId: n.dbGroup, UserIds: []string{alice.user}},
		"device": &raftv1.SetGroupMembers{GroupId: n.dbGroup, DeviceIds: []string{alice.device}},
		"node":   &raftv1.SetNodeGroups{NodeId: n.nodeID(), GroupIds: []string{n.dbGroup}},
		"source": &raftv1.SetPolicy{Text: "allow from group:k8s-prod to any tcp/22\n"},
		"other profile": func() *raftv1.PutProfile {
			p := n.profile("other", n.dbGroup)
			return p
		}(),
	} {
		wantReject(t, n.applyV2(ops(op)), "Kubernetes cluster")
		if t.Failed() {
			t.Fatalf("case %s", name)
		}
	}
	// The profile of the cluster keeps strict outbound, and gets no token.
	p := n.profile("k8s-prod", n.profGroup)
	p.Id = n.prof
	wantReject(t, n.applyV2(ops(p)), "profile of the Kubernetes cluster prod")
	wantReject(t, n.applyV2(ops(n.token("t-proxy", "profile", n.prof, "auto", 1))),
		"profile of the Kubernetes cluster prod")
	// A deleted group leaves the scope.
	mustApply(t, n.applyV2(ops(&raftv1.DeleteGroup{GroupId: n.dbGroup})))
	if n.count(`SELECT count(*) FROM k8s_namespace_groups`) != 0 {
		t.Error("the deleted group stays in the scope")
	}
}

// count returns the result of a SELECT count(*).
func (n *adminNet) count(q string, args ...any) int {
	n.t.Helper()
	var c int
	if err := n.db.QueryRow(q, args...).Scan(&c); err != nil {
		n.t.Fatal(err)
	}
	return c
}

// TestK8sRuleGroups: the identity rules do not give a group of a cluster (plan 56 §11.1); the other groups stay.
func TestK8sRuleGroups(t *testing.T) {
	n := newK8sNet(t)
	mustApply(t, n.putCluster(n.cluster()))
	idp := newID(t, ids.Idp, n.f.now)
	mustApply(t, n.applyV2(ops(&raftv1.PutIdp{Id: idp, Name: "corp", Issuer: "https://idp.example.com", KeyClaim: "sub",
		LoginClaim: "preferred_username", Coupling: "account",
		Clients: []*raftv1.IdpClient{{Kind: "browser", ClientId: "mg", Auth: "none"}}}, n.group("developers"))))
	user := newID(t, ids.User, n.f.now)
	mustApply(t, n.apply(n.enrollOidc(n.oidcDevice("corp", "laptop", func(o *raftv1.EnrollOidcDevice) {
		o.IdpId, o.IdpKey, o.UserId, o.NewUser, o.Login, o.Email = idp, "sub-dave", user, true, "dave", "d@example.com"
		o.Proof = &raftv1.RecordIdpLogin{UserId: user, IdpId: idp, ClientKind: "browser", SealedRefreshToken: []byte("rt"),
			TimeMs: n.now, AuthAtMs: n.now - 1000, Rules: &raftv1.RuleGroups{Groups: []string{"db", "developers", "k8s-prod"}}}
	}))))
	groups, err := column(ctx, n.db, `SELECT g.name FROM rule_memberships m JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = ? ORDER BY g.name`, user)
	if err != nil || len(groups) != 1 || groups[0] != "developers" {
		t.Errorf("the groups of the rules %v, %v; want developers", groups, err)
	}
}
