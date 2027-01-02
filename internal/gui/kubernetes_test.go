package gui

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func (f *fake) K8sClusters(context.Context) (*apiv1.ListK8SClustersResponse, error) {
	pub := &raftv1.PublishService{Id: "k8p_1", Namespace: "tools", Service: "gitlab"}
	return &apiv1.ListK8SClustersResponse{NetworkId: "net_1", Fingerprint: []byte{0xab}, Endpoints: []string{"n1:4243"},
		Clusters: []*apiv1.K8SClusterInfo{{
			Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod", Issuer: "https://kubernetes.default.svc",
				Audience: "magrathea:net_1", Operator: "magrathea-system/magrathea-operator", ProxyNamespace: "magrathea-system",
				MaxServices: 100, Publish: "auto", ProxyKeys: "memory", ZoneNames: []string{"git"},
				Namespaces: []*raftv1.K8SNamespace{{Namespace: "tools", GroupIds: []string{"grp_db"}, ShortNames: []string{"gitlab*"}}}},
			Profile: "k8s-prod", UnpinnedKeyIds: []string{"k9"},
			Publications: []*apiv1.K8SPublication{{Publication: pub, DeviceId: "dev_gitlab", Address4: "10.87.0.17",
				Names: []string{"gitlab.prod.home.internal"}, LastSeenMs: time.Now().Add(-48 * time.Hour).UnixMilli(),
				Identity: "waits", IdentityWaits: "capability", IdentityMode: "strict"}},
			Pending: []*apiv1.K8SPendingRequest{{Namespace: "tools", Service: "wiki", Reason: "NamePending",
				Request: wikiRequest}},
		}}}, nil
}

func (f *fake) PutK8sClusterOp(_ context.Context, s admin.K8sClusterSpec) (*raftv1.PutK8SCluster, error) {
	if s.Name != "prod" && (s.Issuer == "" || len(s.JWKS) == 0 || s.Profile == "") {
		return nil, fmt.Errorf("a new cluster needs the issuer, the keys (JWKS) and the profile")
	}
	o := &raftv1.PutK8SCluster{Id: "k8c_" + s.Name, Name: s.Name, Issuer: s.Issuer, Jwks: s.JWKS, Publish: s.Publish,
		ProxyKeys: s.ProxyKeys, MaxServices: s.MaxServices, ZoneNames: s.ZoneNames, GatewayApi: s.GatewayAPI,
		MaxNames: s.MaxNames, FreeLabels: s.FreeLabels}
	for _, n := range s.Namespaces {
		o.Namespaces = append(o.Namespaces, &raftv1.K8SNamespace{Namespace: n})
	}
	return o, nil
}

func (f *fake) K8sClusterRemoveOp(_ context.Context, name string) (*raftv1.Operation, error) {
	if name != "prod" {
		return nil, fmt.Errorf("no Kubernetes cluster %s", name)
	}
	return admin.Op(&raftv1.RemoveK8SCluster{ClusterId: "k8c_1"}), nil
}

// wikiRequest is the waiting request of the fake.
var wikiRequest = &raftv1.PublishService{Id: "k8p_2", ZoneName: "wiki"}

func (f *fake) K8sServiceOp(_ context.Context, cluster, service string, approve bool, request string) (*raftv1.Operation, error) {
	switch {
	case approve && request != admin.K8sRequestHash(wikiRequest):
		return nil, fmt.Errorf("the waiting request of the Service %s changed", service)
	case cluster == "prod" && service == "tools/wiki" && approve:
		return admin.Op(&raftv1.PublishService{Id: "k8p_2", ZoneName: "wiki"}), nil
	case cluster == "prod" && service == "tools/gitlab" && !approve:
		return admin.Op(&raftv1.UnpublishService{PublicationId: "k8p_1"}), nil
	}
	return nil, fmt.Errorf("no publication of the Service %s in the cluster %s", service, cluster)
}

// TestKubernetesPage (release 0.47, plan 56): the clusters with the warning of an unpinned key and the values of the
// chart, a stale Service, a waiting request; add and change a cluster, remove it, unpublish a Service, approve a
// request.
func TestKubernetesPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := strings.ReplaceAll(e.req("GET", "/kubernetes", nil, nil).Body.String(), "<wbr>", "") // breakable (GUI review 0.54)
	for _, want := range []string{"profile k8s-prod, 1 of 100 Services, 1 waiting, publish auto, keys memory",
		"a signing key of the cluster is not pinned", "cluster: &#34;k8c_1&#34;", "tools:db:gitlab*", "tools/gitlab",
		"10.87.0.17, gitlab.prod.home.internal", "stale: not connected for 24 hours", "the name wiki directly in the zone",
		"/kubernetes/prod/service/approve", "/kubernetes/prod/service/remove", "/kubernetes/prod/remove",
		`<datalist id="profiles">`, "Add a cluster", `name="gatewayapi"`, `name="maxnames"`, `name="freelabels"`,
		// S-343 (SR-2026-12-15): the form sends the hash of the shown request; the page shows it.
		`name="request" value="` + admin.K8sRequestHash(wikiRequest) + `"`, "request " + admin.K8sRequestHash(wikiRequest),
		// Plan 66 §4: the option identity= and the effective identity of a Service.
		"[:identity=&lt;service&gt;,…]",
		"identity of the caller on (waits: the proxy version without the capability device/service-identity-signed; mode strict: only the table of the callers)",
		// The badge of a state has only the state: the notes follow it (plan 77 step f, the gallery).
		`(unpublish it when the Service is gone)</span> <span class="state-note">identity of the caller on`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page Kubernetes has no %q", want)
		}
	}
	e.apply(e.req("POST", "/kubernetes", url.Values{"name": {"dev"}, "issuer": {"https://k.example"},
		"jwks": {`{"keys":[]}`}, "profile": {"k8s-dev"}, "namespaces": {"tools:db\napps"}, "zone": {"git wiki"},
		"publish": {"approval"}, "keys": {"secret"}, "max": {"20"}, "gatewayapi": {"on"}, "maxnames": {"40"},
		"freelabels": {"apps, shared"}}, nil))
	op := e.f.lastOp().GetPutK8SCluster()
	if op.GetName() != "dev" || op.GetPublish() != "approval" || op.GetProxyKeys() != "secret" || op.GetMaxServices() != 20 ||
		len(op.GetNamespaces()) != 2 || op.GetNamespaces()[1].GetNamespace() != "apps" || len(op.GetZoneNames()) != 2 ||
		op.GetGatewayApi() != "on" || op.GetMaxNames() != 40 || strings.Join(op.GetFreeLabels(), ",") != "apps,shared" {
		t.Fatalf("add a cluster: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/kubernetes", url.Values{"name": {"prod"}, "publish": {"auto"}, "namespaces": {""}}, nil))
	if op := e.f.lastOp().GetPutK8SCluster(); op.GetName() != "prod" || len(op.GetNamespaces()) != 0 {
		t.Fatalf("change a cluster: %v", e.f.lastOp())
	}
	for _, bad := range []url.Values{{"name": {"dev"}}, {"name": {""}}, {"name": {"prod"}, "max": {"many"}}, {"name": {"prod"}, "maxnames": {"x"}}} {
		if w := e.req("POST", "/kubernetes", bad, nil); !strings.Contains(w.Header().Get("Location"), "nothing+changed") {
			t.Errorf("a bad cluster %v: %s", bad, w.Header().Get("Location"))
		}
	}
	if w := e.req("POST", "/kubernetes/prod/service/approve", url.Values{"service": {"tools/wiki"}}, nil); !strings.Contains(
		w.Header().Get("Location"), "changed") {
		t.Errorf("an approval without the shown request: %s", w.Header().Get("Location"))
	}
	e.apply(e.req("POST", "/kubernetes/prod/service/approve", url.Values{"service": {"tools/wiki"},
		"request": {admin.K8sRequestHash(wikiRequest)}}, nil))
	if op := e.f.lastOp().GetPublishService(); op.GetId() != "k8p_2" {
		t.Fatalf("approve: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/kubernetes/prod/service/remove", url.Values{"service": {"tools/gitlab"}}, nil))
	if op := e.f.lastOp().GetUnpublishService(); op.GetPublicationId() != "k8p_1" {
		t.Fatalf("unpublish: %v", e.f.lastOp())
	}
	e.apply(e.req("POST", "/kubernetes/prod/remove", url.Values{}, nil))
	if op := e.f.lastOp().GetRemoveK8SCluster(); op.GetClusterId() != "k8c_1" {
		t.Fatalf("remove: %v", e.f.lastOp())
	}
	if w := e.req("POST", "/kubernetes/prod/service/delete", url.Values{"service": {"tools/gitlab"}}, nil); w.Code != 404 {
		t.Errorf("an unknown action: %d", w.Code)
	}
}
