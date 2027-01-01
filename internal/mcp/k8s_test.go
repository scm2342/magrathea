package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func (f *fake) K8sClusters(context.Context) (*apiv1.ListK8SClustersResponse, error) {
	nss := []*raftv1.K8SNamespace{{Namespace: "tools", GroupIds: []string{"grp_db"}, ShortNames: []string{"gitlab*"}}}
	if f.k8sNamespaces != nil {
		nss = f.k8sNamespaces
	}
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
				Namespaces: nss},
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

// TestK8sNamespaceRoundTrip (S-439): list_k8s_clusters gives each field of a namespace entry, and its entry in the
// syntax of propose_k8s_cluster_put gives the same entry again. The test sets each field of the proto message: a
// new field that the list leaves out fails here (a proposal from the list would remove it).
func TestK8sNamespaceRoundTrip(t *testing.T) {
	want := &raftv1.K8SNamespace{}
	fs := want.ProtoReflect().Descriptor().Fields()
	for i := range fs.Len() {
		fd := fs.Get(i)
		switch {
		case fd.Name() == "group_ids":
			want.ProtoReflect().Set(fd, protoreflect.ValueOfList(listOf(want, fd, "grp_db", "grp_web")))
		case fd.Name() == "kind":
			want.ProtoReflect().Set(fd, protoreflect.ValueOfString("routes"))
		case fd.IsList() && fd.Kind() == protoreflect.StringKind:
			want.ProtoReflect().Set(fd, protoreflect.ValueOfList(listOf(want, fd, "a"+string(fd.Name()), "b"+string(fd.Name()))))
		case !fd.IsList() && fd.Kind() == protoreflect.StringKind:
			want.ProtoReflect().Set(fd, protoreflect.ValueOfString("v"+strings.ReplaceAll(string(fd.Name()), "_", "")))
		default:
			t.Fatalf("the test does not know the field %s of K8SNamespace: add it", fd.Name())
		}
	}
	f := &fake{k8sNamespaces: []*raftv1.K8SNamespace{want},
		groups: []*apiv1.Group{{Id: "grp_db", Name: "db"}, {Id: "grp_web", Name: "web"}}}
	cs := session{connect2(t, f, Options{})}
	out, isErr := cs.call(t, "list_k8s_clusters", nil)
	if isErr {
		t.Fatal(out)
	}
	var l struct {
		Clusters []struct {
			Namespaces []struct {
				Namespace  string   `json:"namespace"`
				Kind       string   `json:"kind"`
				Groups     []string `json:"groups"`
				ShortNames []string `json:"short_names"`
				ZoneNames  []string `json:"zone_names"`
				Wildcards  []string `json:"wildcards"`
				Identity   []string `json:"identity"`
				Strict     []string `json:"identity_strict"`
				Entry      string   `json:"entry"`
			} `json:"namespaces"`
		} `json:"clusters"`
	}
	if err := json.NewDecoder(strings.NewReader(out)).Decode(&l); err != nil || len(l.Clusters) != 1 || len(l.Clusters[0].Namespaces) != 1 {
		t.Fatalf("%v: %s", err, out)
	}
	n := l.Clusters[0].Namespaces[0]
	id := map[string]string{"db": "grp_db", "web": "grp_web"}
	toProto := func(s admin.K8sNamespaceSpec) *raftv1.K8SNamespace {
		p := &raftv1.K8SNamespace{Namespace: s.Namespace, ShortNames: s.ShortNames, Kind: s.Kind, ZoneNames: s.ZoneNames,
			Wildcards: s.Wildcards, Identity: s.Identity, IdentityStrict: s.IdentityStrict}
		for _, g := range s.Groups {
			p.GroupIds = append(p.GroupIds, id[g])
		}
		return p
	}
	fields := toProto(admin.K8sNamespaceSpec{Namespace: n.Namespace, Groups: n.Groups, ShortNames: n.ShortNames,
		Kind: n.Kind, ZoneNames: n.ZoneNames, Wildcards: n.Wildcards, Identity: n.Identity, IdentityStrict: n.Strict})
	if !proto.Equal(fields, want) {
		t.Errorf("the fields of the list: %v, want %v", fields, want)
	}
	spec, err := admin.ParseK8sNamespace(n.Entry)
	if err != nil {
		t.Fatalf("the entry %q: %v", n.Entry, err)
	}
	if got := toProto(spec); !proto.Equal(got, want) {
		t.Errorf("the entry %q gives %v, want %v", n.Entry, got, want)
	}
}

// listOf is a list value of the field fd of m.
func listOf(m proto.Message, fd protoreflect.FieldDescriptor, vs ...string) protoreflect.List {
	l := m.ProtoReflect().NewField(fd).List()
	for _, v := range vs {
		l.Append(protoreflect.ValueOfString(v))
	}
	return l
}
