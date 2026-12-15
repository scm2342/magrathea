//go:build !magrathea_agent

package main

import (
	"bytes"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// TestS343ApproveShowsRequest (SR-2026-12-15): show prints the waiting request with its hash and the command of the
// approval; approve needs the hash of the request that the person checked.
func TestS343ApproveShowsRequest(t *testing.T) {
	r := &raftv1.PublishService{Id: "k8p_2", ClusterId: "k8c_1", Namespace: "tools", Service: "wiki", ServiceUid: "u1",
		ServiceAccount: "mg-k8p-2", ServiceAccountUid: "sa-1", Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}},
		Groups: []string{"db"}, ZoneName: "wiki"}
	k := &apiv1.K8SClusterInfo{Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod", ProxyNamespace: "magrathea-system"}}
	var b bytes.Buffer
	k8sPendingText(&b, k, &apiv1.K8SPendingRequest{Namespace: "tools", Service: "wiki", Reason: "NamePending", Request: r})
	h := admin.K8sRequestHash(r)
	for _, want := range []string{"request " + h, "tools/wiki (UID u1)", "magrathea-system/mg-k8p-2 (UID sa-1)", "tcp/443",
		"Groups:         db", "Name in zone:   wiki", "approve -request " + h + " prod tools/wiki"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("show has no %q:\n%s", want, b.String())
		}
	}
	// Not through the CLI: admin opens the agent socket before the flags of the command (the test must not need an
	// agent on the host).
	if err := k8sApproveRequest("", []string{"prod", "tools/wiki"}); err == nil || !strings.Contains(err.Error(), "needs -request") {
		t.Errorf("approve without -request: %v", err)
	}
	if err := k8sApproveRequest(h, []string{"prod", "tools/wiki"}); err != nil {
		t.Errorf("approve with -request: %v", err)
	}
}

// TestS353CleanKeyIDs (SR-2026-12-15): the key IDs of the key report (texts of the operator) reach the terminal only
// clean.
func TestS353CleanKeyIDs(t *testing.T) {
	k := &apiv1.K8SClusterInfo{Cluster: &raftv1.PutK8SCluster{Id: "k8c_1", Name: "prod", ProxyNamespace: "magrathea-system"},
		ReportMs: 1, UnpinnedKeyIds: []string{"k9\x1b[2J"}, UnusedPinnedKeyIds: []string{"k1\u202e"}}
	var b bytes.Buffer
	k8sClusterText(&b, k, &apiv1.ListK8SClustersResponse{}, nil)
	if strings.ContainsAny(b.String(), "\x1b\u202e") || !strings.Contains(b.String(), `k9\x1b[2J`) ||
		!strings.Contains(b.String(), `k1\u202e`) {
		t.Errorf("the key IDs are not clean:\n%q", b.String())
	}
}
