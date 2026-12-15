package server

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/sign"
)

// k8sCluster is a test cluster: the key that signs its ServiceAccount tokens.
type k8sCluster struct {
	t   *testing.T
	key *ecdsa.PrivateKey
	aud string
	pod int
}

func newK8sCluster(t *testing.T, networkID string) *k8sCluster {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &k8sCluster{t: t, key: k, aud: "magrathea:" + networkID}
}

func (c *k8sCluster) jwks() []byte {
	raw, _ := c.key.PublicKey.Bytes()
	enc := base64.RawURLEncoding.EncodeToString
	b, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "kid": "k1", "crv": "P-256",
		"x": enc(raw[1:33]), "y": enc(raw[33:])}}})
	return b
}

// token is a bound token of the ServiceAccount ns/sa (UID uid) in a new pod.
func (c *k8sCluster) token(ns, sa, uid string) string {
	c.pod++
	enc := base64.RawURLEncoding.EncodeToString
	now := time.Now()
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(map[string]any{"iss": "https://kubernetes.default.svc", "aud": []string{c.aud}, "iat": now.Unix(),
		"exp": now.Add(10 * time.Minute).Unix(), "kubernetes.io": map[string]any{"namespace": ns,
			"serviceaccount": map[string]any{"name": sa, "uid": uid},
			"pod":            map[string]any{"name": "pod-" + strings.Repeat("x", c.pod), "uid": "u" + strings.Repeat("x", c.pod)},
			"node":           map[string]any{"name": "k1"}}})
	in := enc(h) + "." + enc(p)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, d[:])
	if err != nil {
		c.t.Fatal(err)
	}
	return in + "." + enc(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// TestK8sService (plan 56 §5, §6): the operator logs in with its token, publishes a Service, and reads the cluster
// with the key report; the proxy enrolls with its token and gets the certificate of the device of the publication
// (mg:service) and a configuration; a token is good for one call; another ServiceAccount is refused; the names of the
// Service are in the zone view of a device that reaches it.
func TestK8sService(t *testing.T) {
	e := newEnv(t, time.Second)
	ctx := context.Background()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	owner := e.enroll(e.net.OwnerToken, "laptop")
	g, db := &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "k8s-prod"}, &raftv1.CreateGroup{Id: mustID(ids.Group), Name: "db"}
	prof := &raftv1.PutProfile{Id: mustID(ids.Profile), Name: "k8s-prod", OutageBudgetMs: 3600_000, BootstrapLifetimeMs: 600_000,
		ApprovalMode: "auto", GroupIds: []string{g.Id}, StrictOutbound: true}
	if res := e.changeSet(owner, op(g), op(db), op(prof)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	kc := newK8sCluster(t, e.net.NetworkID)
	cluster := &raftv1.PutK8SCluster{Id: mustID(ids.K8sCluster), Name: "prod", Issuer: "https://kubernetes.default.svc",
		Jwks: kc.jwks(), Audience: kc.aud, Operator: "magrathea-system/magrathea-operator", ProxyNamespace: "magrathea-system",
		ProfileId: prof.Id, NameTemplate: "{svc}.{ns}", MaxServices: 10, Publish: "auto", ProxyKeys: "memory",
		Namespaces: []*raftv1.K8SNamespace{{Namespace: "tools", GroupIds: []string{db.Id}, ShortNames: []string{"gitlab*"}}}}
	if res := e.changeSet(owner, op(cluster)); res.Rejected() {
		t.Fatal(res.Reason)
	}
	client := apiv1connect.NewK8SServiceClient(apiclient.New([][]byte{e.net.TLSPin}, nil, ""), e.url)

	// The operator. The ServiceAccount of the proxy of a publication is mg-<publication> (S-333).
	pubID := mustID(ids.Publication)
	proxySA := ids.K8sProxyName(pubID)
	opKey, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: cluster.Id,
		Token: kc.token("magrathea-system", proxySA, "sa-1"), PublicKey: opKey.Public().Key})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a login with another ServiceAccount: %v", err)
	}
	opToken := kc.token("magrathea-system", "magrathea-operator", "sa-op")
	login, err := client.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: cluster.Id, Token: opToken,
		PublicKey: opKey.Public().Key}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: cluster.Id, Token: opToken,
		PublicKey: opKey.Public().Key})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("the same token again: %v", err)
	}
	session := login.Msg.GetSession()
	pub := &raftv1.PublishService{Id: pubID, ClusterId: cluster.Id, Namespace: "tools", Service: "gitlab",
		ServiceUid: "svc-1", ServiceAccount: proxySA, ServiceAccountUid: "sa-gitlab",
		Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}}, Groups: []string{"db"}, ShortName: "gitlab"}
	r, err := sign.SignMessage(sign.PurposeK8sRequest, &raftv1.K8SRequest{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), Change: &raftv1.K8SRequest_Publish{Publish: pub}}, opKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: session, Request: r})); err != nil {
		t.Fatal(err)
	}
	other, _, _ := sign.GenerateEd25519()
	bad, _ := sign.SignMessage(sign.PurposeK8sRequest, &raftv1.K8SRequest{Version: 1}, other)
	if _, err := client.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: session, Request: bad})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("a request with another key: %v", err)
	}
	q, err := sign.SignMessage(sign.PurposeK8sQuery, &apiv1.K8SClusterQuery{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), KeyIds: []string{"k1", "k2"}}, opKey)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.GetCluster(ctx, connect.NewRequest(&apiv1.K8SServiceGetClusterRequest{Session: session, Query: q}))
	if err != nil {
		t.Fatal(err)
	}
	if ps := got.Msg.GetPublications(); len(ps) != 1 || ps[0].GetDeviceId() != "" ||
		strings.Join(ps[0].GetNames(), ",") != "gitlab.prod.home.internal,gitlab.tools.prod.home.internal" ||
		got.Msg.GetCluster().GetName() != "prod" || strings.Join(got.Msg.GetUnpinnedKeyIds(), ",") != "k2" {
		t.Errorf("GetCluster: %v", got.Msg)
	}
	if rep, ok := e.srv.K8sKeyReport(cluster.Id); !ok || strings.Join(rep.Unpinned, ",") != "k2" {
		t.Errorf("the key report %v", rep)
	}
	// A query without key IDs (the operator sends them once an hour) keeps the report.
	q2, _ := sign.SignMessage(sign.PurposeK8sQuery, &apiv1.K8SClusterQuery{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli()}, opKey)
	if got, err := client.GetCluster(ctx, connect.NewRequest(&apiv1.K8SServiceGetClusterRequest{Session: session, Query: q2})); err != nil ||
		len(got.Msg.GetUnusedPinnedKeyIds()) != 0 || len(got.Msg.GetUnpinnedKeyIds()) != 0 {
		t.Errorf("GetCluster without key IDs: %v %v", got, err)
	}
	if rep, ok := e.srv.K8sKeyReport(cluster.Id); !ok || strings.Join(rep.Unpinned, ",") != "k2" {
		t.Errorf("the key report after a query without key IDs: %v", rep)
	}
	// The admin view needs the session of a user with a role (internal/admin TestK8sClusters).
	adm := apiv1connect.NewAdminServiceClient(apiclient.New([][]byte{e.net.TLSPin}, owner.signer, e.net.NodeID), e.url)
	if _, err := adm.ListK8SClusters(ctx, connect.NewRequest(&apiv1.ListK8SClustersRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("ListK8sClusters without a session: %v", err)
	}

	// The proxy.
	nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	dk, _, _ := sign.GenerateEd25519()
	enroll := func(token string) (*connect.Response[apiv1.K8SServiceEnrollProxyResponse], error) {
		return client.EnrollProxy(ctx, connect.NewRequest(&apiv1.K8SServiceEnrollProxyRequest{PublicationId: pub.Id, Token: token,
			NebulaPubkey: nk.PublicKey().Bytes(), SigningPubkey: dk.Public().Key}))
	}
	if _, err := enroll(kc.token("magrathea-system", proxySA, "sa-other")); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("another ServiceAccount UID: %v", err)
	}
	if _, err := enroll(kc.token("tools", proxySA, "sa-gitlab")); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("another namespace: %v", err)
	}
	tok := kc.token("magrathea-system", proxySA, "sa-gitlab")
	res, err := enroll(tok)
	if err != nil {
		t.Fatal(err)
	}
	c := parseCert(t, res.Msg.GetOperationalCert())
	if c.Name() != "gitlab.tools.prod.home.internal" || strings.Join(c.Groups(), ",") != "db,k8s-prod,mg:service" ||
		res.Msg.GetConfig() == nil || len(res.Msg.GetManifests()) == 0 || res.Msg.GetQueued() {
		t.Errorf("the certificate %s %v, config %v", c.Name(), c.Groups(), res.Msg.GetConfig() != nil)
	}
	if _, err := enroll(tok); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("the token of the proxy again: %v", err)
	}
	var device string
	if err := e.state.QueryRow(`SELECT device_id FROM k8s_proxies WHERE publication_id = ?`, pub.Id).Scan(&device); err != nil ||
		device != res.Msg.GetDeviceId() {
		t.Fatalf("the device %s, %v", device, err)
	}
	// The device list shows the proxy with the kind service: its cluster and its Service.
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	list, err := (&adminService{e.srv}).ListDevices(sctx, connect.NewRequest(&apiv1.ListDevicesRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range list.Msg.GetDevices() {
		switch {
		case d.GetId() == device && (d.GetK8SCluster() != "prod" || d.GetK8SService() != "tools/gitlab"):
			t.Errorf("the proxy in the device list: %v", d)
		case d.GetId() != device && (d.GetK8SCluster() != "" || d.GetK8SService() != ""):
			t.Errorf("a device that is not a proxy: %v", d)
		}
	}
	// A restart with the same keys: the same device.
	if res2, err := enroll(kc.token("magrathea-system", proxySA, "sa-gitlab")); err != nil || res2.Msg.GetDeviceId() != device {
		t.Errorf("the second enrollment: %v", err)
	}

	// The zone view: the laptop reaches the Service and has its names.
	if res := e.changeSet(owner, op(&raftv1.SetPolicy{Text: "allow from device:laptop to device:gitlab.tools.prod tcp/443\n"})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	snap, err := e.srv.config(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, rec := range snap.bundles[owner.id].GetDns().GetRecords() {
		if rec.GetType() == "A" {
			names = append(names, rec.GetName())
		}
	}
	for _, want := range []string{"gitlab.prod.home.internal", "gitlab.tools.prod.home.internal"} {
		if !slices.Contains(names, want) {
			t.Errorf("the zone view of the laptop has no %s: %v", want, names)
		}
	}
	// A restart without quorum (question 469): new keys; the certificate from the signed publication; the node keeps
	// the keys for the cluster, and the agent API knows the new key at once.
	real := e.srv.cfg.Raft
	e.srv.cfg.Raft = noQuorum{real}
	nk, _ = ecdh.X25519().GenerateKey(rand.Reader)
	dk, _, _ = sign.GenerateEd25519()
	res, err = enroll(kc.token("magrathea-system", proxySA, "sa-gitlab"))
	if err != nil || !res.Msg.GetQueued() || res.Msg.GetDeviceId() != device {
		t.Fatalf("a restart without quorum: %v", err)
	}
	if c := parseCert(t, res.Msg.GetOperationalCert()); string(c.PublicKey()) != string(nk.PublicKey().Bytes()) {
		t.Error("the certificate is not for the new key")
	}
	proxy := apiv1connect.NewAgentServiceClient(apiclient.New([][]byte{e.net.TLSPin}, dk, e.net.NodeID), e.url)
	if _, err := proxy.Renew(ctx, connect.NewRequest(&apiv1.RenewRequest{Operational: true})); err != nil {
		t.Errorf("a renewal with the queued key: %v", err)
	}
	e.srv.cfg.Raft = real
	if done, err := e.srv.replayQueue(ctx); err != nil || !done {
		t.Fatalf("replay: %v %v", done, err)
	}
	var epoch int
	if err := e.state.QueryRow(`SELECT key_epoch FROM devices WHERE id = ? AND nebula_pubkey = ?`, device,
		nk.PublicKey().Bytes()).Scan(&epoch); err != nil || epoch != 1 {
		t.Errorf("after the replay: epoch %d, %v", epoch, err)
	}

	if acts := e.auditActions(); !slices.Contains(acts, auditK8sLogin) || !slices.Contains(acts, auditK8sPublished) ||
		!slices.Contains(acts, auditK8sEnrolled) {
		t.Errorf("audit %v", acts)
	}
}
