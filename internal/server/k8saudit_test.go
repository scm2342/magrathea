package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestK8sPublishedAuditMany: the audit event k8s.published of a request with many names keeps the Service, the number
// and the hash of the names, and the names that fit into the limit of the details (S-458).
func TestK8sPublishedAuditMany(t *testing.T) {
	x := newK8sTestEnv(t)
	e, kc, cluster, client := x.e, x.kc, x.cluster, x.client
	ctx := context.Background()
	opKey, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	login, err := client.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: cluster.Id,
		Token: kc.token("magrathea-system", "magrathea-operator", "sa-op"), PublicKey: opKey.Public().Key}))
	if err != nil {
		t.Fatal(err)
	}
	pubID := mustID(ids.Publication)
	pub := &raftv1.PublishService{Id: pubID, ClusterId: cluster.Id, Namespace: "tools", Service: "gitlab",
		ServiceUid: "svc-1", ServiceAccount: ids.K8sProxyName(pubID), ServiceAccountUid: "sa-gitlab",
		Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}}}
	// 70 names of a usual length: a gateway with 70 routes.
	for i := range 70 {
		pub.Names = append(pub.Names, &raftv1.K8SExtraName{Name: fmt.Sprintf("gitlab-app-%02d.prod", i),
			SourceKind: "route", SourceNamespace: "tools", SourceObject: fmt.Sprintf("HTTPRoute/application-%02d", i)})
	}
	r, err := sign.SignMessage(sign.PurposeK8sRequest, &raftv1.K8SRequest{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), Change: &raftv1.K8SRequest_Publish{Publish: pub}}, opKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: login.Msg.GetSession(),
		Request: r})); err != nil {
		t.Fatal(err)
	}
	rows, err := e.local.Query(`SELECT payload FROM local_audit_events ORDER BY time_ms, id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var p []byte
		if err := rows.Scan(&p); err != nil {
			t.Fatal(err)
		}
		ev := &raftv1.AuditEvent{}
		if err := proto.Unmarshal(p, ev); err != nil {
			t.Fatal(err)
		}
		if ev.GetAction() != auditK8sPublished {
			continue
		}
		found = true
		var d struct {
			Namespace, Service string
			Names              []string
			NamesTotal         int    `json:"names_total"`
			NamesSHA256        string `json:"names_sha256"`
			NamesCut           bool   `json:"names_cut"`
		}
		if err := json.Unmarshal(ev.GetDetails(), &d); err != nil {
			t.Fatal(err)
		}
		if len(ev.GetDetails()) > fsm.MaxAuditDetails || d.Namespace != "tools" || d.Service != "gitlab" ||
			d.NamesTotal != 70 || len(d.NamesSHA256) != 64 || !d.NamesCut || len(d.Names) < 10 ||
			d.Names[0] != "gitlab-app-00.prod (route tools/HTTPRoute/application-00)" {
			t.Errorf("the audit event k8s.published: %s", ev.GetDetails())
		}
	}
	if !found {
		t.Fatal("no event k8s.published")
	}
}
