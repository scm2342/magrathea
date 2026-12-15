package mcp

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

func (f *fake) K8sClusters(context.Context) (*apiv1.ListK8SClustersResponse, error) {
	pub := &raftv1.PublishService{Id: "k8p_1", ClusterId: "k8c_1", Namespace: "tools", Service: "gitlab",
		ServiceUid: "uid-1", ServiceAccount: "mg-k8p-1", ServiceAccountUid: "sa-1",
		Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}}, Groups: []string{"db"}, ShortName: "gitlab"}
	waiting := &raftv1.PublishService{Id: "k8p_2", Namespace: "tools", Service: "wiki", ZoneName: "wiki"}
	return &apiv1.ListK8SClustersResponse{NetworkId: "net_1", Fingerprint: []byte{0xab}, Endpoints: []string{"n1:4243"},
		Pins: [][]byte{{0xcd}}, Clusters: []*apiv1.K8SClusterInfo{{
			Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod", Issuer: "https://kubernetes.default.svc",
				Jwks: []byte(`{"keys":[]}`), Audience: "magrathea:net_1", Operator: "magrathea-system/magrathea-operator",
				ProxyNamespace: "magrathea-system", ProfileId: "prf_1", NameTemplate: "{svc}.{ns}", MaxServices: 100,
				Publish: "auto", ProxyKeys: "memory", ZoneNames: []string{"git"},
				Namespaces: []*raftv1.K8SNamespace{{Namespace: "tools", GroupIds: []string{"grp_db"}, ShortNames: []string{"gitlab*"}}}},
			Profile: "k8s-prod", ReportMs: time.Now().UnixMilli(), UnpinnedKeyIds: []string{"k9\u202e"},
			UnusedPinnedKeyIds: []string{"k0"},
			Publications: []*apiv1.K8SPublication{{Publication: pub, DeviceId: "dev_gitlab", Address4: "10.87.0.17",
				Address6: "fd00::17", Names: []string{"gitlab.prod.home.internal"},
				LastSeenMs: time.Now().Add(-48 * time.Hour).UnixMilli()}},
			Pending: []*apiv1.K8SPendingRequest{{Namespace: "tools", Service: "wiki", Reason: "NamePending", Request: waiting}},
		}}}, f.auth()
}

func (f *fake) PutK8sClusterOp(_ context.Context, s admin.K8sClusterSpec) (*raftv1.PutK8SCluster, error) {
	if s.Name != "prod" && (s.Issuer == "" || len(s.JWKS) == 0 || s.Profile == "") {
		return nil, fmt.Errorf("a new cluster needs the issuer, the keys (JWKS) and the profile")
	}
	o := &raftv1.PutK8SCluster{Id: "k8c_1", Name: s.Name, Issuer: s.Issuer, Jwks: s.JWKS, Publish: s.Publish}
	for _, n := range s.Namespaces {
		o.Namespaces = append(o.Namespaces, &raftv1.K8SNamespace{Namespace: n})
	}
	return o, f.auth()
}

func (f *fake) K8sClusterRemoveOp(_ context.Context, name string) (*raftv1.Operation, error) {
	if name != "prod" {
		return nil, fmt.Errorf("no Kubernetes cluster %s", name)
	}
	return admin.Op(&raftv1.RemoveK8SCluster{ClusterId: "k8c_1"}), f.auth()
}

func (f *fake) K8sServiceOp(_ context.Context, cluster, service string, approve bool, _ string) (*raftv1.Operation, error) {
	if cluster != "prod" || service != "tools/gitlab" {
		return nil, fmt.Errorf("no publication of the Service %s in the cluster %s", service, cluster)
	}
	if approve {
		return admin.Op(&raftv1.PublishService{Id: "k8p_1"}), f.auth()
	}
	return admin.Op(&raftv1.UnpublishService{PublicationId: "k8p_1"}), f.auth()
}

// TestK8s: the read of the clusters (with the chart values and a stale publication) and the proposals of a cluster
// object and of an unpublish. The approval of a waiting request has no tool (the guard rail of a publication).
func TestK8s(t *testing.T) {
	f := &fake{}
	cs := session{connect2(t, f, Options{})}
	out, isErr := cs.call(t, "list_k8s_clusters", nil)
	if isErr {
		t.Fatal(out)
	}
	for _, w := range []string{`"name":"prod"`, `"profile":"k8s-prod"`, `"service":"tools/gitlab"`, `"ports":["tcp/443"]`,
		`"address4":"10.87.0.17"`, `"stale":true`, `"reason":"NamePending"`, `"zone_name":"wiki"`, `"unpinned_key_ids":["k9\\u202e"]`,
		`cluster: \"k8c_1\"`, `"tls_pins":["cd"]`, `"short_names":["gitlab*"]`} {
		if !strings.Contains(out, w) {
			t.Errorf("list_k8s_clusters: no %s in %s", w, out)
		}
	}
	runCases(t, f, cs, []toolCase{
		{"propose_k8s_cluster_put", map[string]any{"name": "prod", "publish": "approval", "namespaces": []string{"tools:db"}},
			`"putK8sCluster":{"id":"k8c_1","name":"prod","namespaces":[{"namespace":"tools:db"}],"publish":"approval"}`},
		{"propose_k8s_cluster_put", map[string]any{"name": "dev"}, ""},
		{"propose_k8s_cluster_remove", map[string]any{"name": "prod"}, `"removeK8sCluster":{"clusterId":"k8c_1"}`},
		{"propose_k8s_cluster_remove", map[string]any{"name": "nope"}, ""},
		{"propose_k8s_service_remove", map[string]any{"cluster": "prod", "service": "tools/gitlab"},
			`"unpublishService":{"publicationId":"k8p_1"}`},
		{"propose_k8s_service_remove", map[string]any{"cluster": "prod", "service": "tools/wiki"}, ""},
	})
	// The approval applies the PublishService of the operator: a guard rail (TestReadTools: no tool for it).
	if guardRail(admin.Op(&raftv1.PublishService{Id: "k8p_1"})) == "" {
		t.Error("the guard rail of a publication")
	}
}
