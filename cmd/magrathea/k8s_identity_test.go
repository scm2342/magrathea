//go:build !magrathea_agent

package main

import (
	"bytes"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
)

// TestK8sIdentityText (plan 66 §4): admin k8s cluster show has the field identity of a namespace entry, and admin k8s
// service show the effective identity of the caller of the Service.
func TestK8sIdentityText(t *testing.T) {
	k := &apiv1.K8SClusterInfo{Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod", ProxyNamespace: "magrathea-system",
		Namespaces: []*raftv1.K8SNamespace{{Namespace: "tools", Identity: []string{"gitlab", "wiki*"}}}}}
	var b bytes.Buffer
	k8sClusterText(&b, k, &apiv1.ListK8SClustersResponse{}, nil)
	if !strings.Contains(b.String(), "identity of the caller for gitlab, wiki*") {
		t.Errorf("the cluster:\n%s", b.String())
	}
	for _, c := range []struct{ state, waits, want string }{
		{"active", "", "Identity:         on (active)\n"},
		{"waits", "gate", "Identity:         on (waits: the gate k8s/identity)\n"},
		{"off", "", "Identity:         off\n"},
	} {
		b.Reset()
		k8sPublicationText(&b, k, &apiv1.K8SPublication{Publication: &raftv1.PublishService{Namespace: "tools",
			Service: "gitlab"}, Identity: c.state, IdentityWaits: c.waits}, nil)
		if !strings.Contains(b.String(), c.want) {
			t.Errorf("%s %s:\n%s", c.state, c.waits, b.String())
		}
	}
}
