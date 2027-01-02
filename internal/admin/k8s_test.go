package admin

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/gen/magrathea/local/v1/localv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/ids"
	"google.golang.org/protobuf/proto"
)

// TestK8sClusters (plan 56 §4): an admin puts a cluster object with the names of its groups and reads it with the
// values of the Helm chart; a cluster without a publication has no stale publication; the admin removes it.
func TestK8sClusters(t *testing.T) {
	first := ownerNode(t, nil)
	alice := first.c
	ctx := context.Background()
	setupLogin(t, alice, "alice")
	id := func(p string) string {
		v, err := ids.New(p, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	g, db := &raftv1.CreateGroup{Id: id(ids.Group), Name: "k8s-prod"}, &raftv1.CreateGroup{Id: id(ids.Group), Name: "db"}
	prof := &raftv1.PutProfile{Id: id(ids.Profile), Name: "k8s-prod", OutageBudgetMs: 86400_000, BootstrapLifetimeMs: 600_000,
		ApprovalMode: "auto", GroupIds: []string{g.Id}, StrictOutbound: true}
	if _, err := alice.Submit(ctx, Op(g), Op(db), Op(prof)); err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	raw, _ := k.PublicKey.Bytes()
	enc := base64.RawURLEncoding.EncodeToString
	jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "kid": "k1", "crv": "P-256",
		"x": enc(raw[1:33]), "y": enc(raw[33:])}}})
	spec, err := ParseK8sNamespace("tools:db:gitlab*")
	if err != nil || spec.Namespace != "tools" || spec.Groups[0] != "db" || spec.ShortNames[0] != "gitlab*" {
		t.Fatalf("ParseK8sNamespace: %+v %v", spec, err)
	}
	if _, err := ParseK8sNamespace("a:b:c:d"); err == nil {
		t.Error("ParseK8sNamespace accepted four parts")
	}
	ns, err := alice.K8sNamespaces(ctx, []K8sNamespaceSpec{spec})
	if err != nil || len(ns) != 1 || ns[0].GetGroupIds()[0] != db.Id {
		t.Fatalf("K8sNamespaces: %v %v", ns, err)
	}
	if _, err := alice.K8sNamespaces(ctx, []K8sNamespaceSpec{{Namespace: "x", Groups: []string{"nope"}}}); err == nil {
		t.Error("an unknown group")
	}
	if _, err := alice.PutK8sClusterOp(ctx, K8sClusterSpec{Name: "prod", Issuer: "https://kubernetes.default.svc"}); err == nil {
		t.Error("PutK8sClusterOp: a new cluster without the keys and the profile")
	}
	o, err := alice.PutK8sClusterOp(ctx, K8sClusterSpec{Name: "prod", Issuer: "https://kubernetes.default.svc", JWKS: jwks,
		Profile: "k8s-prod", Namespaces: []string{"tools:db:gitlab*"}})
	if err != nil {
		t.Fatal(err)
	}
	cid := o.GetId()
	if o.GetProfileId() != prof.Id || o.GetPublish() != "auto" || o.GetProxyKeys() != "memory" || o.GetMaxServices() != 100 ||
		len(o.GetNamespaces()) != 1 || o.GetNamespaces()[0].GetGroupIds()[0] != db.Id {
		t.Fatalf("PutK8sClusterOp: %v", o)
	}
	if _, err := alice.Submit(ctx, Op(o)); err != nil {
		t.Fatal(err)
	}
	// A change keeps the other values; SetNamespaces with no namespace empties the scope.
	o, err = alice.PutK8sClusterOp(ctx, K8sClusterSpec{Name: "prod", Publish: "approval", SetNamespaces: true})
	// S-345 (SR-2026-12-15): only the given fields; the state keeps the others (not the pinned keys of one node).
	if err != nil || o.GetId() != cid || o.GetPublish() != "approval" || len(o.GetJwks()) != 0 || len(o.GetNamespaces()) != 0 ||
		strings.Join(o.GetKeep(), ",") != "issuer,jwks,audience,operator,proxy_namespace,profile_id,name_template,zone_names,"+
			"max_services,proxy_keys,gateway_api,max_names,free_labels" {
		t.Fatalf("PutK8sClusterOp of a change: %v %v", o, err)
	}
	if _, err := alice.Submit(ctx, Op(o)); err != nil {
		t.Fatal(err)
	}
	if k, _, err := alice.K8sCluster(ctx, "prod"); err != nil || k.GetCluster().GetIssuer() != "https://kubernetes.default.svc" ||
		len(k.GetCluster().GetJwks()) == 0 || k.GetCluster().GetPublish() != "approval" || len(k.GetCluster().GetNamespaces()) != 0 {
		t.Fatalf("the cluster after the change: %v %v", k, err)
	}
	// Plan 59 §8: the fields of the Kubernetes names and the options of a namespace entry.
	o, err = alice.PutK8sClusterOp(ctx, K8sClusterSpec{Name: "prod", GatewayAPI: "on", MaxNames: 50,
		FreeLabels: []string{"apps", "apps"}, Namespaces: []string{"tools:db:gitlab*,*.apps:zone-names=docs"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Submit(ctx, Op(o)); err != nil {
		t.Fatal(err)
	}
	kn, _, err := alice.K8sCluster(ctx, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if kc := kn.GetCluster(); kc.GetGatewayApi() != "on" || kc.GetMaxNames() != 50 || strings.Join(kc.GetFreeLabels(), ",") != "apps" ||
		len(kc.GetNamespaces()) != 1 || K8sNamespaceText(kc.GetNamespaces()[0], map[string]string{db.Id: "db"}) !=
		"tools:db:*.apps,gitlab*:zone-names=docs" || kc.GetPublish() != "approval" {
		t.Fatalf("the names fields: %v", kc)
	}
	// Plan 77 §4.6: a new list of the namespaces keeps identity_strict of an entry with the field identity.
	strict := proto.Clone(kn.GetCluster()).(*raftv1.PutK8SCluster)
	strict.Namespaces[0].Identity, strict.Namespaces[0].IdentityStrict = []string{"gitlab*"}, []string{"gitlab"}
	if _, err := alice.Submit(ctx, Op(strict)); err != nil {
		t.Fatal(err)
	}
	o, err = alice.PutK8sClusterOp(ctx, K8sClusterSpec{Name: "prod", Namespaces: []string{
		"tools:db:*.apps,gitlab*:zone-names=docs:identity=gitlab*"}})
	if err != nil || len(o.GetNamespaces()) != 1 || strings.Join(o.GetNamespaces()[0].GetIdentityStrict(), ",") != "gitlab" {
		t.Fatalf("a change of a strict entry: %v %v", o, err)
	}
	o, err = alice.PutK8sClusterOp(ctx, K8sClusterSpec{Name: "prod", Namespaces: []string{
		"tools:db:*.apps,gitlab*:zone-names=docs"}})
	if err != nil || len(o.GetNamespaces()[0].GetIdentityStrict()) != 0 {
		t.Fatalf("an entry without the field identity: %v %v", o, err)
	}
	if _, err := alice.Submit(ctx, Op(o)); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.K8sServiceOp(ctx, "prod", "tools/gitlab", false, ""); err == nil {
		t.Error("K8sServiceOp: a Service without a publication")
	}
	if _, err := alice.K8sServiceOp(ctx, "prod", "gitlab", true, ""); err == nil {
		t.Error("K8sServiceOp: a Service without a namespace")
	}
	if _, err := alice.K8sServiceOp(ctx, "nope", "tools/gitlab", true, ""); err == nil {
		t.Error("K8sServiceOp: an unknown cluster")
	}
	c, l, err := alice.K8sCluster(ctx, "prod")
	if err != nil || c == nil {
		t.Fatalf("K8sCluster: %v %v", c, err)
	}
	if c.GetProfile() != "k8s-prod" || c.GetCluster().GetId() != cid || len(c.GetPublications()) != 0 || c.GetReportMs() != 0 ||
		len(l.GetFingerprint()) != 0 || len(l.GetPins()) != 0 || len(l.GetEndpoints()) != 0 { // S-344: no agent socket
		t.Errorf("the cluster %v, the list %v", c, l)
	}
	if v := K8sChartValues(c, l); !strings.Contains(v, "cluster: \""+cid+"\"") || !strings.Contains(v, "need the agent") || !strings.Contains(v, "serviceAccount:\n  name: \"magrathea-operator\"") {
		t.Errorf("K8sChartValues:\n%s", v)
	}
	rm, err := alice.K8sClusterRemoveOp(ctx, "prod")
	if err != nil || rm.GetRemoveK8SCluster().GetClusterId() != cid {
		t.Fatalf("K8sClusterRemoveOp: %v %v", rm, err)
	}
	if _, err := alice.Submit(ctx, rm); err != nil {
		t.Fatal(err)
	}
	if c, _, err := alice.K8sCluster(ctx, "prod"); err != nil || c != nil {
		t.Errorf("after the removal: %v %v", c, err)
	}
}

// TestParseK8sNamespace: the entry of a namespace with the options kind= and zone-names= at the end.
func TestParseK8sNamespace(t *testing.T) {
	for in, want := range map[string]string{
		"tools":                                      "tools [] [] '' [] [] [] nil",
		"tools:db,web:gitlab*":                       "tools [db web] [gitlab*] '' [] [] [] nil",
		"web::*.apps:kind=routes":                    "web [] [*.apps] 'routes' [] [] [] nil",
		"docs:::zone-names=docs, help":               "docs [] [] '' [docs help] [] [] nil",
		"web:::wildcards=apps,a.apps":                "web [] [] '' [] [apps a.apps] [] nil",
		"tools:db:identity=web,git*":                 "tools [db] [] '' [] [] [web git*] nil",
		"tools:identity=a:identity=b":                "error",
		"tools:db:kind=services":                     "tools [db] [] '' [] [] [] nil",
		"gw:kind=controller:zone-names=":             "gw [] [] 'controller' [] [] [] nil",
		"tools:kind=routes:db":                       "error",
		"tools:a:b:c":                                "error",
		"tools:kind=x=y:kind=routes":                 "error",
		"tools:size=3":                               "error",
		":db":                                        "error",
		"tools:zone-names=a:zone-names=b":            "error",
		"tools:identity=git*:identity-strict=gitlab": "tools [] [] '' [] [] [git*] [gitlab]",
		"tools:identity=git*:identity-strict=":       "tools [] [] '' [] [] [git*] []",
	} {
		n, err := ParseK8sNamespace(in)
		got := "error"
		if err == nil {
			strict := "nil" // nil keeps the value of the state
			if n.IdentityStrict != nil {
				strict = fmt.Sprint(n.IdentityStrict)
			}
			got = fmt.Sprintf("%s %v %v '%s' %v %v %v %s", n.Namespace, n.Groups, n.ShortNames, n.Kind, n.ZoneNames,
				n.Wildcards, n.Identity, strict)
		}
		if got != want {
			t.Errorf("%q: %s, want %s (%v)", in, got, want, err)
		}
	}
}

// TestK8sOps: the approval of a waiting request (admin k8s service approve) and the removal of a publication are
// operations of an admin.
func TestK8sOps(t *testing.T) {
	if Op(&raftv1.PublishService{Id: "k8p_1"}).GetPublishService().GetId() != "k8p_1" ||
		Op(&raftv1.UnpublishService{PublicationId: "k8p_1"}).GetUnpublishService() == nil {
		t.Error("the operations of the publications")
	}
}

// TestK8sPublicationStale: a publication is stale only when its device was seen, and more than 24 hours ago. A new
// proxy has no presence before the next report of a server node; it is not stale.
func TestK8sPublicationStale(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	for _, c := range []struct {
		device string
		seen   time.Time
		want   bool
	}{
		{"", time.Time{}, false},
		{"dev_1", time.Time{}, false},
		{"dev_1", now.Add(-time.Hour), false},
		{"dev_1", now.Add(-25 * time.Hour), true},
	} {
		p := &apiv1.K8SPublication{DeviceId: c.device}
		if !c.seen.IsZero() {
			p.LastSeenMs = c.seen.UnixMilli()
		}
		if got := K8sPublicationStale(p, now); got != c.want {
			t.Errorf("device %q seen %v: stale %v, want %v", c.device, c.seen, got, c.want)
		}
	}
}

// TestS343Approval (SR-2026-12-15): the approval takes the waiting request of the asked Service, and with the hash of
// the shown request only that request (a newer request of the operator is not approved blind).
func TestS343Approval(t *testing.T) {
	req := &raftv1.PublishService{Id: "k8p_1", ClusterId: "k8c_1", Namespace: "tools", Service: "wiki", ZoneName: "wiki"}
	k := &apiv1.K8SClusterInfo{Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod"},
		Pending: []*apiv1.K8SPendingRequest{{Namespace: "tools", Service: "wiki", Request: req}}}
	h := K8sRequestHash(req)
	if r, err := k8sApproval(k, "tools", "wiki", h); err != nil || r != req {
		t.Errorf("the shown request: %v %v", r, err)
	}
	if r, err := k8sApproval(k, "tools", "wiki", ""); err != nil || r != req {
		t.Errorf("without a hash: %v %v", r, err)
	}
	newer := proto.Clone(req).(*raftv1.PublishService)
	newer.ZoneName = "www"
	k.Pending[0].Request = newer
	if _, err := k8sApproval(k, "tools", "wiki", h); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Errorf("a newer request: %v", err)
	}
	k.Pending[0].Request = &raftv1.PublishService{ClusterId: "k8c_1", Namespace: "tools", Service: "gitlab"}
	if _, err := k8sApproval(k, "tools", "wiki", ""); err == nil || !strings.Contains(err.Error(), "another Service") {
		t.Errorf("a request of another Service: %v", err)
	}
	if _, err := k8sApproval(k, "tools", "other", ""); err == nil {
		t.Error("a Service without a request")
	}
}

// identityDev is a device whose agent has the identity id.
type identityDev struct {
	Device
	id *localv1.GetIdentityResponse
}

func (d identityDev) Local() localv1connect.LocalAgentServiceClient { return identityLocal{id: d.id} }

type identityLocal struct {
	localv1connect.LocalAgentServiceClient
	id *localv1.GetIdentityResponse
}

func (l identityLocal) GetIdentity(context.Context, *connect.Request[localv1.GetIdentityRequest]) (*connect.Response[localv1.GetIdentityResponse], error) {
	return connect.NewResponse(l.id), nil
}

// TestS344ChartNetwork (SR-2026-12-15): the network values of the chart come from the agent of this device (it checked
// the manifest chain), not from the answering node; a node of another network is refused; all values are quoted.
func TestS344ChartNetwork(t *testing.T) {
	fp := bytes.Repeat([]byte{1}, 32)
	c := &Client{dev: identityDev{id: &localv1.GetIdentityResponse{NetworkId: "net_1", NetworkFingerprint: fp,
		Targets: []*localv1.Target{{Base: "https://n1.example:4243", NodeId: "n1", Pins: [][]byte{{0xaa}}},
			{Base: "https://10.87.0.1:4243", NodeId: "n1", Pins: [][]byte{{0xaa}}, Overlay: true},
			{Base: "https://n2.example:4243", NodeId: "n2", Pins: [][]byte{{0xbb}}}}}}}
	l := &apiv1.ListK8SClustersResponse{NetworkId: "net_1", Fingerprint: fp, Endpoints: []string{"https://evil:4243"},
		Pins: [][]byte{{0xee}}}
	if err := c.k8sNetwork(context.Background(), l); err != nil {
		t.Fatal(err)
	}
	k := &apiv1.K8SClusterInfo{Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Audience: "magrathea:net_1",
		ProxyKeys: "memory\ninjected: true"}}
	v := K8sChartValues(k, l)
	for _, want := range []string{`- "https://n1.example:4243"`, `- "https://n2.example:4243"`, `- "aa"`, `- "bb"`,
		`proxyKeys: "memory\ninjected: true"`} {
		if !strings.Contains(v, want) {
			t.Errorf("the values have no %s:\n%s", want, v)
		}
	}
	if strings.Contains(v, "evil") || strings.Contains(v, `"ee"`) || strings.Contains(v, "10.87.0.1") {
		t.Errorf("the values of the node or an overlay address:\n%s", v)
	}
	for _, bad := range []*apiv1.ListK8SClustersResponse{{NetworkId: "net_1", Fingerprint: bytes.Repeat([]byte{2}, 32)},
		{NetworkId: "net_2", Fingerprint: fp}} {
		if err := c.k8sNetwork(context.Background(), bad); err == nil || !strings.Contains(err.Error(), "another network") {
			t.Errorf("a node of another network %v: %v", bad, err)
		}
	}
}

// TestApprovalSourceNamespace (plan 59 §3.6): a Service can have a waiting request for each source namespace (the
// routes of other namespaces). The hash selects the request; without a hash, more than one request is an error.
func TestApprovalSourceNamespace(t *testing.T) {
	a := &raftv1.PublishService{Id: "k8p_1", ClusterId: "k8c_1", Namespace: "gw", Service: "envoy",
		Names: []*raftv1.K8SExtraName{{Name: "wiki", SourceKind: "route", SourceNamespace: "team-a", SourceObject: "wiki"}}}
	b := &raftv1.PublishService{Id: "k8p_1", ClusterId: "k8c_1", Namespace: "gw", Service: "envoy",
		Names: []*raftv1.K8SExtraName{{Name: "shop", SourceKind: "route", SourceNamespace: "team-b", SourceObject: "shop"}}}
	k := &apiv1.K8SClusterInfo{Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod"},
		Pending: []*apiv1.K8SPendingRequest{
			{Namespace: "gw", Service: "envoy", Reason: "NamePending", SourceNamespace: "team-a", Request: a},
			{Namespace: "gw", Service: "envoy", Reason: "NamePending", SourceNamespace: "team-b", Request: b}}}
	if r, err := k8sApproval(k, "gw", "envoy", K8sRequestHash(b)); err != nil || r != b {
		t.Errorf("the request of team-b: %v %v", r, err)
	}
	if r, err := k8sApproval(k, "gw", "envoy", K8sRequestHash(a)); err != nil || r != a {
		t.Errorf("the request of team-a: %v %v", r, err)
	}
	if _, err := k8sApproval(k, "gw", "envoy", ""); err == nil || !strings.Contains(err.Error(), "team-a, team-b") {
		t.Errorf("two requests without a hash: %v", err)
	}
	if _, err := k8sApproval(k, "gw", "envoy", "0011223344556677"); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Errorf("an unknown hash: %v", err)
	}
}

// TestK8sIdentityText (plan 66 §4): the effective identity of the caller of a publication in the frontends.
func TestK8sIdentityText(t *testing.T) {
	for _, c := range []struct{ state, waits, want string }{
		{"active", "", "on (active)"},
		{"waits", "gate", "on (waits: the gate k8s/identity)"},
		{"waits", "capability", "on (waits: the proxy version without the capability device/service-identity-signed)"},
		{"waits", "limit", "on (waits: more callers than the limit)"},
		{"waits", "annotation", "on (waits: no annotation magrathea.io/proxy-protocol: v2)"},
		{"off", "", "off"},
		{"", "", ""},
	} {
		if got := K8sIdentityText(c.state, c.waits); got != c.want {
			t.Errorf("%s %s: %q, want %q", c.state, c.waits, got, c.want)
		}
	}
}

// TestIdentityText (plan 74 step f, plan 77 step f): the same words for each kind; the gate and the capability of the
// kind; the mode of the identity, its reason and the end of the warm-up.
func TestIdentityText(t *testing.T) {
	end := time.Date(2027, 2, 3, 4, 5, 6, 0, time.UTC).UnixMilli()
	for _, c := range []struct {
		kind string
		s    IdentityStatus
		want string
	}{
		{IdentityKindService, IdentityStatus{State: "active"}, "on (active)"},
		{IdentityKindService, IdentityStatus{State: "waits", Waits: "gate"}, "on (waits: the gate services/identity)"},
		{IdentityKindService, IdentityStatus{State: "waits", Waits: "capability"}, "on (waits: the agent of the host " +
			"without the capability device/service-identity or device/service-identity-tcp)"},
		{IdentityKindService, IdentityStatus{State: "waits", Waits: "limit"}, "on (waits: more callers than the limit)"},
		{IdentityKindWorkload, IdentityStatus{State: "waits", Waits: "limit"}, "on (waits: more callers than the limit)"},
		{IdentityKindWorkload, IdentityStatus{State: "off"}, "off"},
		{IdentityKindWorkload, IdentityStatus{}, ""},
		// Plan 77: the mode.
		{IdentityKindService, IdentityStatus{State: "active", Mode: "certificate"}, "on (active; mode certificate)"},
		{IdentityKindService, IdentityStatus{State: "active", Mode: "strict"},
			"on (active; mode strict: only the table of the callers)"},
		{IdentityKindService, IdentityStatus{State: "active", Mode: "table", ModeReason: "warm-up", CertFromMs: end},
			"on (active; mode table: waits for the warm-up until 2027-02-03T04:05:06Z)"},
		{IdentityKindService, IdentityStatus{State: "active", Mode: "table", ModeReason: "warm-up"},
			"on (active; mode table: waits for the warm-up)"},
		{IdentityKindService, IdentityStatus{State: "active", Mode: "table", ModeReason: "gate"},
			"on (active; mode table: waits for the gate services/identity-cert)"},
		{IdentityKindService, IdentityStatus{State: "active", Mode: "table", ModeReason: "capability"},
			"on (active; mode table: waits for the capability device/service-identity-cert of the agent of the host)"},
		{IdentityKindK8s, IdentityStatus{State: "active", Mode: "table", ModeReason: "capability"},
			"on (active; mode table: waits for the capability device/service-identity-cert of the proxy version)"},
		{IdentityKindWorkload, IdentityStatus{State: "active", Mode: "table", ModeReason: "capability"},
			"on (active; mode table: waits for the capability device/service-identity-cert of each instance)"},
		{IdentityKindService, IdentityStatus{State: "waits", Waits: "limit", Mode: "table", ModeReason: "warm-up",
			CertFromMs: end}, "on (waits: more callers than the limit; mode table: waits for the warm-up until " +
			"2027-02-03T04:05:06Z)"},
		{IdentityKindService, IdentityStatus{State: "active", Mode: "table"}, "on (active; mode table)"},
		{IdentityKindService, IdentityStatus{State: "off", Mode: "certificate"}, "off"},
	} {
		if got := IdentityText(c.kind, c.s); got != c.want {
			t.Errorf("%s %+v: %q, want %q", c.kind, c.s, got, c.want)
		}
	}
}

// TestIdentityStatusOf (plan 77 step f): the status of each kind has the fields of its info.
func TestIdentityStatusOf(t *testing.T) {
	want := IdentityStatus{State: "waits", Waits: "limit", Mode: "table", ModeReason: "warm-up", CertFromMs: 7}
	for name, got := range map[string]IdentityStatus{
		"service": ServiceIdentityStatus(&apiv1.ServiceIdentityInfo{IdentityState: "waits", IdentityWaits: "limit",
			IdentityMode: "table", IdentityModeReason: "warm-up", IdentityCertFromMs: 7}),
		"workload": WorkloadIdentityStatus(&apiv1.WorkloadClassInfo{IdentityState: "waits", IdentityWaits: "limit",
			IdentityMode: "table", IdentityModeReason: "warm-up", IdentityCertFromMs: 7}),
		"k8s": K8sIdentityStatus(&apiv1.K8SPublication{Identity: "waits", IdentityWaits: "limit",
			IdentityMode: "table", IdentityModeReason: "warm-up", IdentityCertFromMs: 7}),
	} {
		if got != want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
