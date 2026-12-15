package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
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
	if err != nil || o.GetId() != cid || o.GetPublish() != "approval" || len(o.GetJwks()) == 0 || len(o.GetNamespaces()) != 0 {
		t.Fatalf("PutK8sClusterOp of a change: %v %v", o, err)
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
		len(l.GetFingerprint()) != 32 || len(l.GetPins()) == 0 || len(l.GetEndpoints()) == 0 {
		t.Errorf("the cluster %v, the list %v", c, l)
	}
	if v := K8sChartValues(c, l); !strings.Contains(v, "cluster: \""+cid+"\"") || !strings.Contains(v, "serviceAccount:\n  name: \"magrathea-operator\"") {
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
