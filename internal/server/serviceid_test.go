package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestK8sServiceIDKey (plan 66 §5): the enrollment of a proxy and each renewal of its operational certificate give
// the statement ServiceIdKey of its signing key, signed by the node key: the field service, the publication, the
// Nebula key and the times of the certificate. Without the gate k8s/identity: the certificate without a statement.
// S-529 (SR-2026-12-25): only for a publication whose namespace entry permits the identity (identity=); without the
// permission the certificate comes without a statement, and the next renewal after the permission has it.
func TestK8sServiceIDKey(t *testing.T) {
	x := newK8sTestEnv(t)
	e, kc, cluster, client := x.e, x.kc, x.cluster, x.client
	ctx := context.Background()
	opKey, _, _ := sign.GenerateEd25519()
	login, err := client.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: cluster.Id,
		Token: kc.token("magrathea-system", "magrathea-operator", "sa-op"), PublicKey: opKey.Public().Key}))
	if err != nil {
		t.Fatal(err)
	}
	pubID := mustID(ids.Publication)
	pub := &raftv1.PublishService{Id: pubID, ClusterId: cluster.Id, Namespace: "tools", Service: "gitlab",
		ServiceUid: "svc-1", ServiceAccount: ids.K8sProxyName(pubID), ServiceAccountUid: "sa-gitlab",
		Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}}, Groups: []string{"db"}}
	r, _ := sign.SignMessage(sign.PurposeK8sRequest, &raftv1.K8SRequest{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), Change: &raftv1.K8SRequest_Publish{Publish: pub}}, opKey)
	if _, err := client.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: login.Msg.GetSession(),
		Request: r})); err != nil {
		t.Fatal(err)
	}
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	dk, _, _ := sign.GenerateEd25519()
	res, err := client.EnrollProxy(ctx, connect.NewRequest(&apiv1.K8SServiceEnrollProxyRequest{PublicationId: pubID,
		Token: kc.token("magrathea-system", ids.K8sProxyName(pubID), "sa-gitlab"), NebulaPubkey: nk.PublicKey().Bytes(),
		SigningPubkey: dk.Public().Key}))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(what string, s *signv1.Signed) {
		t.Helper()
		if s == nil {
			t.Fatalf("%s: no statement", what)
		}
		if err := sign.VerifyAll(sign.PurposeServiceIDKey, s, sign.PublicKey{Algorithm: signv1.Algorithm_ALGORITHM_ED25519,
			Key: e.srv.cfg.NodeKey.Public().(ed25519.PublicKey)}); err != nil {
			t.Errorf("%s: the signature: %v", what, err)
		}
		st := &signv1.ServiceIdKey{}
		if err := proto.Unmarshal(s.GetBody(), st); err != nil {
			t.Fatal(err)
		}
		if st.GetService() != "gitlab.tools.prod" || st.GetPublicationId() != pubID || st.GetNodeId() != e.srv.cfg.NodeID ||
			st.GetNetworkId() != e.net.NetworkID || !bytes.Equal(st.GetSigningPubkey(), dk.Public().Key) ||
			!bytes.Equal(st.GetNebulaPubkey(), nk.PublicKey().Bytes()) || st.GetNotAfterMs() <= time.Now().UnixMilli() {
			t.Errorf("%s: the statement %v", what, st)
		}
	}
	if s := res.Msg.GetServiceidKey(); s != nil {
		t.Errorf("a statement at the enrollment without the permission of the namespace entry: %v", s)
	}

	pc := apiv1connect.NewAgentServiceClient(apiclient.New([][]byte{e.net.TLSPin}, dk, e.net.NodeID), e.url)
	renew := func() *apiv1.RenewResponse {
		t.Helper()
		r, err := pc.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true}))
		if err != nil || len(r.Msg.GetCerts().GetOperationalCert()) == 0 {
			t.Fatalf("the renewal: %v", err)
		}
		return r.Msg
	}
	if s := renew().GetServiceidKey(); s != nil {
		t.Errorf("a statement at a renewal without the permission of the namespace entry: %v", s)
	}
	on := proto.Clone(cluster).(*raftv1.PutK8SCluster)
	on.Namespaces[0].Identity = []string{"git*"}
	if res := e.changeSet(x.owner, op(on)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	verify("the renewal after the permission", renew().GetServiceidKey())

	// Without the gate: the certificate, no statement.
	if _, err := e.state.Exec(`DELETE FROM enabled_features WHERE feature = ?`, fsm.FeatureK8sIdentity); err != nil {
		t.Fatal(err)
	}
	if s := renew().GetServiceidKey(); s != nil {
		t.Errorf("a statement without the gate: %v", s)
	}
}
