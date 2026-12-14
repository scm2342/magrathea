package fsm

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/statemodel"
)

// jwksOf is the key set of the ES256 key k with the key ID k1.
func jwksOf(t testing.TB, k *ecdsa.PrivateKey) []byte {
	t.Helper()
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
	tokenKey                 *ecdsa.PrivateKey // the key of the cluster that signs the ServiceAccount tokens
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
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	n.tokenKey = k
	return n
}

// cluster is a valid PutK8sCluster of the cluster prod with the namespace tools (the group db and the short names
// gitlab*).
func (n *k8sNet) cluster() *raftv1.PutK8SCluster {
	return &raftv1.PutK8SCluster{Id: newID(n.t, ids.K8sCluster, n.f.now), Name: "prod", Issuer: "https://kubernetes.default.svc",
		Jwks: jwksOf(n.t, n.tokenKey), Audience: "magrathea:" + n.f.payload.GetNetworkId(), Operator: "magrathea-system/magrathea-operator",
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

// operator is the operator of a cluster in a test: its key and the session of the fixture node.
type operator struct {
	cluster string
	key     sign.Signer
	session *signv1.Signed
	last    int64
}

func (n *k8sNet) newOperator(cluster string) *operator {
	n.t.Helper()
	key, pub, err := sign.GenerateEd25519()
	if err != nil {
		n.t.Fatal(err)
	}
	_ = pub
	s := &signv1.K8SSession{Version: 1, SessionId: newID(n.t, ids.Session, n.f.now), NetworkId: n.f.payload.GetNetworkId(),
		ClusterId: cluster, PublicKey: key.Public().Key, IssuerNodeId: n.nodeID(), IssuedMs: n.now, ExpiresMs: n.now + 3600_000,
		Pod: "magrathea-system/operator-0"}
	signed, err := sign.SignMessage(sign.PurposeK8sSession, s, n.f.node)
	if err != nil {
		n.t.Fatal(err)
	}
	return &operator{cluster: cluster, key: key, session: signed, last: n.now - 1000}
}

// request is a K8S_REQUEST of the operator with the change (a PublishService or an UnpublishService).
func (n *k8sNet) request(op *operator, change proto.Message) []byte {
	n.t.Helper()
	op.last++
	r := &raftv1.K8SRequest{Version: 1, NetworkId: n.f.payload.GetNetworkId(), ClusterId: op.cluster, TimeMs: op.last}
	switch v := change.(type) {
	case *raftv1.PublishService:
		r.Change = &raftv1.K8SRequest_Publish{Publish: v}
	case *raftv1.UnpublishService:
		r.Change = &raftv1.K8SRequest_Unpublish{Unpublish: v}
	}
	signed, err := sign.SignMessage(sign.PurposeK8sRequest, r, op.key)
	if err != nil {
		n.t.Fatal(err)
	}
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_K8S_REQUEST,
		&raftv1.K8SRequestCommand{Session: op.session, Request: signed, TimeMs: n.now})
}

// service is a publication of the Service ns/svc with the port tcp/443.
func (n *k8sNet) service(cluster, ns, svc string) *raftv1.PublishService {
	return &raftv1.PublishService{Id: newID(n.t, ids.Publication, n.f.now), ClusterId: cluster, Namespace: ns, Service: svc,
		ServiceUid: "uid-" + svc, ServiceAccount: "proxy-" + svc, ServiceAccountUid: "sa-" + svc,
		Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}}}
}

// names returns the names of the publications: "name kind" sorted.
func (n *k8sNet) names() string {
	n.t.Helper()
	list, err := column(ctx, n.db, `SELECT name || ' ' || kind FROM k8s_names ORDER BY name`)
	if err != nil {
		n.t.Fatal(err)
	}
	return strings.Join(list, ", ")
}

// TestK8sPublish: the operator publishes a Service inside the scope; the names, the groups and the reserved address
// of its proxy (plan 56 §6, §7).
func TestK8sPublish(t *testing.T) {
	n := newK8sNet(t)
	k := n.cluster()
	k.ZoneNames = []string{"*-prod", "owner-laptop"}
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	s := n.service(k.Id, "tools", "gitlab")
	s.Groups, s.ShortName, s.ZoneName = []string{"db"}, "gitlab", "gitlab-prod"
	mustApply(t, n.apply(n.request(op, s)))
	if got := n.names(); got != "gitlab-prod zone, gitlab.prod short, gitlab.tools.prod template" {
		t.Errorf("names %q", got)
	}
	var proxy string
	var host int
	if err := n.db.QueryRow(`SELECT name, host_number FROM k8s_proxies`).Scan(&proxy, &host); err != nil ||
		proxy != "gitlab.tools.prod" || host != 17 {
		t.Errorf("proxy %s %d, %v", proxy, host, err)
	}
	// The address is reserved: the next device gets the next one.
	if h, _, _, err := NextDeviceAddrs(ctx, n.db, n.f.payload.GetNetworkId(), n.now); err != nil || h != 18 {
		t.Errorf("next address %d, %v", h, err)
	}
	// A replay of the request is refused.
	data := n.request(op, s)
	mustApply(t, n.apply(data))
	wantReject(t, n.apply(data), "replay")

	// The scope: a namespace, a group, a short name and a zone name outside it; the limit; the conflicts.
	for want, edit := range map[string]func(*raftv1.PublishService){
		"not in the scope of the cluster":    func(p *raftv1.PublishService) { p.Namespace = "other" },
		"GroupNotPermitted":                  func(p *raftv1.PublishService) { p.Groups = []string{"k8s-prod"} },
		"NameNotPermitted":                   func(p *raftv1.PublishService) { p.ShortName = "wiki" },
		"NameConflict: the name gitlab.prod": func(p *raftv1.PublishService) { p.ShortName = "gitlab" },
		"NameConflict: the name gitlab-prod": func(p *raftv1.PublishService) { p.ZoneName = "gitlab-prod" },
		"is the name of a device":            func(p *raftv1.PublishService) { p.ZoneName = "owner-laptop" },
		"has the publication":                func(p *raftv1.PublishService) { p.Service = "gitlab" },
		"ports must be sorted": func(p *raftv1.PublishService) {
			p.Ports = append(p.Ports, &raftv1.K8SPort{Protocol: "tcp", Port: 80})
		},
		"publication ID": func(p *raftv1.PublishService) { p.Id = "x" },
	} {
		p := n.service(k.Id, "tools", "wiki")
		p.ShortName = "gitlab-wiki"
		edit(p)
		wantReject(t, n.apply(n.request(op, p)), want)
	}
	// A name of a Service directly in the zone is reserved.
	wantReject(t, n.applyV2(ops(n.dnsRecord("gitlab-prod", "A", "10.0.0.3"))), "name of a Kubernetes Service")
	// A user can not publish without a request of the operator.
	wantReject(t, n.applyV2(ops(n.service(k.Id, "tools", "wiki"))), "has no request")

	// A name directly in the zone outside zone_names: the publication applies without it; the request waits for a
	// person (plan 56 §7.3). The approval is a change set with the same operation.
	wiki := n.service(k.Id, "tools", "wiki")
	wiki.ZoneName = "wiki"
	mustApply(t, n.apply(n.request(op, wiki)))
	if got := n.names(); got != "gitlab-prod zone, gitlab.prod short, gitlab.tools.prod template, wiki.tools.prod template" {
		t.Errorf("names %q", got)
	}
	if n.count(`SELECT count(*) FROM k8s_pending WHERE reason = 'NamePending'`) != 1 {
		t.Error("no pending request")
	}
	other := proto.Clone(wiki).(*raftv1.PublishService)
	other.ZoneName = "wiki2"
	wantReject(t, n.applyV2(ops(other)), "not equal to the request")
	mustApply(t, n.applyV2(ops(wiki)))
	if !strings.Contains(n.names(), "wiki zone") || n.count(`SELECT count(*) FROM k8s_pending`) != 0 {
		t.Errorf("after the approval: names %q", n.names())
	}
	// The approved name stays with a later change of the operator (another port).
	wiki.Ports = append(wiki.Ports, &raftv1.K8SPort{Protocol: "tcp", Port: 8443})
	mustApply(t, n.apply(n.request(op, wiki)))
	if !strings.Contains(n.names(), "wiki zone") || n.count(`SELECT count(*) FROM k8s_pending`) != 0 {
		t.Errorf("after a change: names %q", n.names())
	}
	mustApply(t, n.apply(n.request(op, &raftv1.UnpublishService{PublicationId: wiki.Id})))

	// The cluster with publish approval: each request waits; an equal request of the applied publication does not.
	k.Publish = "approval"
	mustApply(t, n.putCluster(k))
	wiki = n.service(k.Id, "tools", "wiki")
	mustApply(t, n.apply(n.request(op, wiki)))
	if n.count(`SELECT count(*) FROM k8s_pending WHERE reason = 'Pending'`) != 1 ||
		n.count(`SELECT count(*) FROM k8s_publications WHERE service = 'wiki'`) != 0 {
		t.Error("the request does not wait")
	}
	wantReject(t, n.apply(n.request(op, n.service(k.Id, "other", "x"))), "not in the scope") // checked before it waits
	mustApply(t, n.applyV2(ops(wiki)))
	mustApply(t, n.apply(n.request(op, wiki)))
	if n.count(`SELECT count(*) FROM k8s_pending`) != 0 {
		t.Error("an equal request waits")
	}
	mustApply(t, n.apply(n.request(op, &raftv1.UnpublishService{PublicationId: wiki.Id})))
	k.Publish = "auto"
	k.MaxServices = 1
	mustApply(t, n.putCluster(k))
	wantReject(t, n.apply(n.request(op, n.service(k.Id, "tools", "wiki"))), "maximum of 1")

	// The unpublish removes the names and frees the reserved address at once (no device yet).
	mustApply(t, n.apply(n.request(op, &raftv1.UnpublishService{PublicationId: s.Id})))
	if n.names() != "" || n.count(`SELECT count(*) FROM k8s_proxies`) != 0 {
		t.Error("the publication stays")
	}
	if h, _, _, err := NextDeviceAddrs(ctx, n.db, n.f.payload.GetNetworkId(), n.now); err != nil || h != 17 {
		t.Errorf("next address %d, %v", h, err)
	}
}

// TestK8sSmallerScope: a smaller scope removes the publications, the groups and the names outside it (plan 56 §4).
func TestK8sSmallerScope(t *testing.T) {
	n := newK8sNet(t)
	k := n.cluster()
	k.Namespaces = append(k.Namespaces, &raftv1.K8SNamespace{Namespace: "web", ShortNames: []string{"*"}})
	k.ZoneNames = []string{"*"}
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	s := n.service(k.Id, "tools", "gitlab")
	s.Groups, s.ShortName, s.ZoneName = []string{"db"}, "gitlab", "gitlab"
	mustApply(t, n.apply(n.request(op, s)))
	mustApply(t, n.apply(n.request(op, n.service(k.Id, "web", "www"))))
	k.MaxServices = 1
	wantReject(t, n.putCluster(k), "more than max_services")
	k.MaxServices = 100
	k.Namespaces = []*raftv1.K8SNamespace{{Namespace: "tools"}}
	k.ZoneNames = nil
	k.NameTemplate = "{ns}-{svc}"
	mustApply(t, n.putCluster(k))
	if got := n.names(); got != "tools-gitlab.prod template" {
		t.Errorf("names %q", got)
	}
	if n.count(`SELECT count(*) FROM k8s_publications`) != 1 || n.count(`SELECT count(*) FROM k8s_publication_groups`) != 0 {
		t.Error("the publication of web or the group db stays")
	}
	// The removal of the cluster removes its publications.
	mustApply(t, n.applyV2(ops(&raftv1.RemoveK8SCluster{ClusterId: k.Id})))
	if n.count(`SELECT count(*) FROM k8s_publications`) != 0 {
		t.Error("the publications stay")
	}
}

// TestK8sSession: the session of an operator is signed by an active node, for the cluster, at most 1 hour; the
// request is signed by its key.
func TestK8sSession(t *testing.T) {
	n := newK8sNet(t)
	k := n.cluster()
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	other, _, _ := sign.GenerateEd25519()
	forged := *op
	forged.key = other
	wantReject(t, n.apply(n.request(&forged, n.service(k.Id, "tools", "a"))), "signature of the request")
	selfSigned := n.newOperator(k.Id)
	body := &signv1.K8SSession{}
	_ = proto.Unmarshal(selfSigned.session.GetBody(), body)
	selfSigned.session, _ = sign.SignMessage(sign.PurposeK8sSession, body, other)
	wantReject(t, n.apply(n.request(selfSigned, n.service(k.Id, "tools", "a"))), "signature of the session")
	long := n.newOperator(k.Id)
	_ = proto.Unmarshal(long.session.GetBody(), body)
	body.ExpiresMs = body.IssuedMs + 2*3600_000
	long.session, _ = sign.SignMessage(sign.PurposeK8sSession, body, n.f.node)
	wantReject(t, n.apply(n.request(long, n.service(k.Id, "tools", "a"))), "longer than 1 hour")
	stranger := n.newOperator("k8c_00000000000000000000000000")
	wantReject(t, n.apply(n.request(stranger, n.service(k.Id, "tools", "a"))), "no cluster")
	mustApply(t, n.apply(n.request(op, n.service(k.Id, "tools", "a"))))
}

// TestK8sPolicyDevice: the device of a Service is a destination of the policy, never a source (plan 56 §7.1, §11.1).
func TestK8sPolicyDevice(t *testing.T) {
	n := newK8sNet(t)
	k := n.cluster()
	mustApply(t, n.putCluster(k))
	mustApply(t, n.apply(n.request(n.newOperator(k.Id), n.service(k.Id, "tools", "gitlab"))))
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to device:gitlab.tools.prod tcp/443\n"})))
	wantReject(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from device:gitlab.tools.prod to any tcp/22\n"})),
		"only permitted after to")
	wantReject(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to device:wiki.tools.prod tcp/443\n"})),
		"wiki.tools.prod")
}

// TestK8sReachWarnings: the review of PutK8sCluster and of a policy change shows the rules that reach the Services of
// a cluster (plan 56 §4).
func TestK8sReachWarnings(t *testing.T) {
	n := newK8sNet(t)
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to group:db tcp/5432\nallow from any to any icmp\n"})))
	k := n.cluster()
	rv, err := Preview(ctx, n.db, n.owner.user, ops(k), n.now)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"the Kubernetes cluster prod: line 1 admits any to group:db",
		"the Kubernetes cluster prod: line 2 admits any to any"}
	for _, w := range want {
		if !slices.Contains(rv.Warnings, w) {
			t.Errorf("warnings %q, want %q", rv.Warnings, w)
		}
	}
	mustApply(t, n.putCluster(k))
	rv, err = Preview(ctx, n.db, n.owner.user, ops(&raftv1.SetPolicy{Text: "allow from any to group:k8s-prod tcp/443\n"}), n.now)
	if err != nil || !slices.Contains(rv.Warnings, "the Kubernetes cluster prod: line 1 admits any to group:k8s-prod") {
		t.Errorf("warnings of a policy change %q, %v", rv.Warnings, err)
	}
}

// proxyToken is a bound ServiceAccount token of the proxy of the Service svc (the ServiceAccount of n.service) in
// the pod pod, issued at the time of the test, signed with the key of the cluster.
func (n *k8sNet) proxyToken(svc, pod string, iat int64) string {
	n.t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "k1", "typ": "JWT"})
	c, _ := json.Marshal(map[string]any{"iss": "https://kubernetes.default.svc", "aud": []string{"magrathea:" +
		n.f.payload.GetNetworkId()}, "iat": iat / 1000, "exp": iat/1000 + 600,
		"kubernetes.io": map[string]any{"namespace": "magrathea-system",
			"serviceaccount": map[string]any{"name": "proxy-" + svc, "uid": "sa-" + svc},
			"pod":            map[string]any{"name": pod, "uid": "uid-" + pod}, "node": map[string]any{"name": "k1"}}})
	in := enc(h) + "." + enc(c)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, n.tokenKey, d[:])
	if err != nil {
		n.t.Fatal(err)
	}
	return in + "." + enc(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// proxyKeys are new keys of a proxy.
func proxyKeys(t *testing.T) (nebula, signing []byte) {
	t.Helper()
	nebula = make([]byte, 32)
	if _, err := rand.Read(nebula); err != nil {
		t.Fatal(err)
	}
	k, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return nebula, k.Public().Key
}

// enrollProxy is an ENROLL_K8S_PROXY of the node.
func (n *k8sNet) enrollProxy(pub, device, token string, nebula, signing []byte) []byte {
	n.t.Helper()
	return n.nodeCommand(n.f.node, n.nodeID(), raftv1.CommandType_COMMAND_TYPE_ENROLL_K8S_PROXY,
		&raftv1.EnrollK8SProxy{TimeMs: n.now, PublicationId: pub, DeviceId: device, NebulaPubkey: nebula,
			SigningPubkey: signing, Token: token})
}

// TestK8sEnrollProxy: the first enrollment makes the device of a publication with the reserved name and address, the
// profile of the cluster and mg:service; a later one changes the keys (the next epoch), and the same keys again
// change nothing (plan 56 §5.4, §11.1). A token of another ServiceAccount, of another key, or the token of the last
// enrollment is refused.
func TestK8sEnrollProxy(t *testing.T) {
	n := newK8sNet(t)
	k := n.cluster()
	mustApply(t, n.putCluster(k))
	op := n.newOperator(k.Id)
	s := n.service(k.Id, "tools", "gitlab")
	s.Groups = []string{"db"}
	mustApply(t, n.apply(n.request(op, s)))
	var host int
	if err := n.db.QueryRow(`SELECT host_number FROM k8s_proxies`).Scan(&host); err != nil {
		t.Fatal(err)
	}
	// The entitlement of the publication (plan 56 §5.5): the certificate of its device for each key, and the cluster.
	e, err := statemodel.Entitlement(ctx, n.db, s.Id)
	if err != nil || e.GetKind() != "k8s-proxy" || e.GetName() != "gitlab.tools.prod.home.internal" ||
		strings.Join(e.GetGroups(), ",") != "db,k8s-prod,mg:service" || len(e.GetNetworks()) != 2 ||
		e.GetK8SServiceAccountUid() != "sa-gitlab" || e.GetK8SNamespace() != "magrathea-system" || len(e.GetNebulaPubkey()) != 0 ||
		e.GetMaxLifetimeMs() == 0 {
		t.Fatalf("the entitlement %v, %v", e, err)
	}
	signed := proto.Clone(e).(*raftv1.Entitlement)
	signed.VoterId, signed.TimeMs, signed.ValidUntilMs = n.nodeID(), n.now, n.now+3600_000
	mustApply(t, n.apply(n.entitlements(n.f.node, signed)))
	if _, sigs, err := EntitlementSignatures(ctx, n.db, s.Id, time.UnixMilli(n.now)); err != nil || len(sigs) != 1 {
		t.Errorf("the signature of a voter on the publication: %d, %v", len(sigs), err)
	}
	dev := newID(t, ids.Device, n.f.now)
	neb, sig := proxyKeys(t)
	wantReject(t, n.apply(n.enrollProxy(s.Id, dev, n.proxyToken("wiki", "p-0", n.now), neb, sig)), "ServiceAccount of the publication")
	other := n.newK8sTokenKey()
	wantReject(t, n.apply(n.enrollProxy(s.Id, dev, other, neb, sig)), "signature is not valid")
	tok := n.proxyToken("gitlab", "p-0", n.now)
	mustApply(t, n.apply(n.enrollProxy(s.Id, dev, tok, neb, sig)))
	var name, profile, state string
	var dhost, epoch int
	if err := n.db.QueryRow(`SELECT name, owner_profile_id, state, host_number, key_epoch FROM devices WHERE id = ?
		AND owner_user_id IS NULL`, dev).Scan(&name, &profile, &state, &dhost, &epoch); err != nil || name != "gitlab.tools.prod" ||
		profile != n.prof || state != "active" || dhost != host || epoch != 0 {
		t.Fatalf("device %s %s %s %d %d, %v", name, profile, state, dhost, epoch, err)
	}
	if d, err := statemodel.Entitlement(ctx, n.db, dev); err != nil || d.GetName() != e.GetName() ||
		strings.Join(d.GetGroups(), ",") != strings.Join(e.GetGroups(), ",") || strings.Join(d.GetNetworks(), ",") != strings.Join(e.GetNetworks(), ",") {
		t.Errorf("the device entitlement %v differs from the publication %v, %v", d, e, err)
	}
	groups, err := statemodel.Groups(ctx, n.db, dev, profile, "", "", true)
	if err != nil || strings.Join(groups, ",") != "db,k8s-prod,mg:service" {
		t.Errorf("groups %v, %v", groups, err)
	}
	if n.count(`SELECT count(*) FROM k8s_proxies WHERE device_id = ? AND pod = 'p-0' AND k8s_node = 'k1'`, dev) != 1 {
		t.Error("the proxy row")
	}
	// The device of the proxy is a device of the profile of the cluster: the invariants of the cluster still pass.
	mustApply(t, n.applyV2(ops(&raftv1.SetPolicy{Text: "allow from any to device:gitlab.tools.prod tcp/443\n"})))
	// The same keys again: no change. The token of the last enrollment with new keys: a replay.
	mustApply(t, n.apply(n.enrollProxy(s.Id, "", n.proxyToken("gitlab", "p-0", n.now+1000), neb, sig)))
	neb2, sig2 := proxyKeys(t)
	wantReject(t, n.apply(n.enrollProxy(s.Id, "", tok, neb2, sig2)), "replay")
	// A restart: new keys, the same device, name and address, the next epoch.
	n.now += 60_000
	mustApply(t, n.apply(n.enrollProxy(s.Id, "", n.proxyToken("gitlab", "p-1", n.now), neb2, sig2)))
	if n.count(`SELECT count(*) FROM devices WHERE id = ? AND key_epoch = 1 AND nebula_pubkey = ? AND host_number = ?`,
		dev, neb2, host) != 1 || n.count(`SELECT count(*) FROM devices`) != n.count(`SELECT count(*) FROM devices WHERE id <> ?`, dev)+1 {
		t.Error("the rotation")
	}
	// The policy model: the server nodes accept mg:service at the API port.
	m, err := statemodel.Model(ctx, n.db, n.f.payload.GetNetworkId(), "home.internal", 4242)
	if err != nil || !m.Services {
		t.Errorf("model services %v, %v", m != nil && m.Services, err)
	}
	// The unpublish revokes the device.
	mustApply(t, n.apply(n.request(op, &raftv1.UnpublishService{PublicationId: s.Id})))
	if n.count(`SELECT count(*) FROM devices WHERE id = ? AND state = 'revoked'`, dev) != 1 {
		t.Error("the device of an unpublished Service is not revoked")
	}
}

// newK8sTokenKey is a token of the proxy gitlab signed by another key with the pinned key ID.
func (n *k8sNet) newK8sTokenKey() string {
	n.t.Helper()
	pinned := n.tokenKey
	defer func() { n.tokenKey = pinned }()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		n.t.Fatal(err)
	}
	n.tokenKey = k
	return n.proxyToken("gitlab", "p-0", n.now)
}
