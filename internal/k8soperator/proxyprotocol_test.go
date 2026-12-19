package k8soperator

import (
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/k8sapi"
	"github.com/scm2342/magrathea/internal/k8sproxy"
)

// TestProxyProtocol (plan 59 §5): the annotation magrathea.io/proxy-protocol: v2 goes into the configuration of the
// proxy; another value gives no header and a warning; with node ports the Service gets ProxyProtocolNodePorts.
func TestProxyProtocol(t *testing.T) {
	cfg := testConfig(t)
	for _, tc := range []struct {
		ann       string
		nodePorts bool
		want      string
		warnings  []string
	}{
		{"", false, "", nil},
		{"v2", false, "v2", nil},
		{" V2 ", false, "v2", nil},
		{"v1", false, "", []string{"ProtocolNotSupported"}},
		{"v2", true, "v2", []string{"ProxyProtocolNodePorts"}},
		{"", true, "", nil},
	} {
		svc := &Service{Metadata: k8sapi.ObjectMeta{Namespace: "tools", Name: "web", UID: "u",
			Annotations: map[string]string{}}}
		if tc.ann != "" {
			svc.Metadata.Annotations[annProxyProtocol] = tc.ann
		}
		svc.Spec.ClusterIP = "10.43.0.10"
		svc.Spec.Ports = []ServicePort{{Port: 80, NodePort: map[bool]int{true: 30080}[tc.nodePorts]}}
		alloc := tc.nodePorts
		svc.Spec.AllocateLoadBalancerNodePorts = &alloc
		p := &proxy{cfg: cfg, cluster: &raftv1.PutK8SCluster{ProxyKeys: "memory"}, svc: svc,
			pub: &apiv1.K8SPublication{Publication: &raftv1.PublishService{Id: "k8p_1"}}}
		conf, err := p.config()
		if err != nil {
			t.Fatal(err)
		}
		pc, err := k8sproxy.ParseConfig([]byte(conf))
		if err != nil {
			t.Fatalf("%q: %v\n%s", tc.ann, err, conf)
		}
		if pc.ProxyProtocol != tc.want {
			t.Errorf("%q: proxy_protocol %q, want %q", tc.ann, pc.ProxyProtocol, tc.want)
		}
		w := map[string]string{}
		proxyProtocolWarnings(svc, w)
		for _, typ := range tc.warnings {
			if w[typ] == "" {
				t.Errorf("%q node ports %v: no warning %s: %v", tc.ann, tc.nodePorts, typ, w)
			}
		}
		if len(w) != len(tc.warnings) {
			t.Errorf("%q node ports %v: warnings %v", tc.ann, tc.nodePorts, w)
		}
	}
}
