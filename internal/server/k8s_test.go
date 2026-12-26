package server

import (
	"cmp"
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
	dto "github.com/prometheus/client_model/go"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/ratelimit"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// k8sCluster is a test cluster: the key that signs its ServiceAccount tokens.
type k8sCluster struct {
	t   *testing.T
	key *ecdsa.PrivateKey
	aud string
	pod int
	kid string // the key ID of the tokens (empty: k1)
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
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": cmp.Or(c.kid, "k1"), "typ": "JWT"})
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
// k8sTestEnv is a network with an owner, a cluster profile, a group db and the cluster prod (namespace tools).
type k8sTestEnv struct {
	e       *env
	owner   *agent
	kc      *k8sCluster
	cluster *raftv1.PutK8SCluster
	client  apiv1connect.K8SServiceClient
}

func newK8sTestEnv(t *testing.T) *k8sTestEnv {
	t.Helper()
	e := newEnv(t, time.Second)
	if err := e.srv.ReportVersion(context.Background(), nil); err != nil {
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

	return &k8sTestEnv{e: e, owner: owner, kc: kc, cluster: cluster, client: client}
}

func TestK8sService(t *testing.T) {
	x := newK8sTestEnv(t)
	e, owner, kc, cluster, client := x.e, x.owner, x.kc, x.cluster, x.client
	ctx := context.Background()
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
	otherKey, _, _ := sign.GenerateEd25519()
	if _, err := client.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: cluster.Id, Token: opToken,
		PublicKey: otherKey.Public().Key})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("the same token for another key: %v", err)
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
	// S-349 (SR-2026-12-15): at most 16 key IDs of at most 128 bytes in a report.
	for name, ids := range map[string][]string{"17 IDs": strings.Split(strings.Repeat("k,", 16)+"k", ","),
		"a long ID": {strings.Repeat("k", 129)}, "a control character (S-353)": {"k\x1b[2J"}} {
		q3, _ := sign.SignMessage(sign.PurposeK8sQuery, &apiv1.K8SClusterQuery{Version: 1, NetworkId: e.net.NetworkID,
			ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), KeyIds: ids}, opKey)
		if _, err := client.GetCluster(ctx, connect.NewRequest(&apiv1.K8SServiceGetClusterRequest{Session: session,
			Query: q3})); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("a key report with %s: %v", name, err)
		}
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
	// The same token again: a retry with the same keys passes (S-350), with other keys it is refused.
	if again, err := enroll(tok); err != nil || again.Msg.GetDeviceId() != res.Msg.GetDeviceId() {
		t.Errorf("a retry with the same token and keys: %v", err)
	}
	nk0, dk0 := nk, dk
	nk, _ = ecdh.X25519().GenerateKey(rand.Reader)
	dk, _, _ = sign.GenerateEd25519()
	if _, err := enroll(tok); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("the token of the proxy for other keys: %v", err)
	}
	nk, dk = nk0, dk0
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
	// Plan 68 §4.2 (SEC-02): a proxy is a service device without a limit by default; a confirmation limit of its profile
	// caps its certificate at the due time (§8.2: the test of step f).
	now := time.Now()
	due := now.Add(30 * time.Minute) // shorter than the operational lifetime of the profile (about 82 minutes)
	week := 7 * 24 * time.Hour
	if _, err := e.state.Exec(`UPDATE profiles SET confirm_ms = ? WHERE name = 'k8s-prod'`, week.Milliseconds()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE devices SET confirmed_ms = ?1, created_ms = ?1 WHERE id = ?2`,
		due.Add(-week).UnixMilli(), device); err != nil {
		t.Fatal(err)
	}
	if _, err := e.state.Exec(`UPDATE networks SET idle_start_ms = min(idle_start_ms, ?)`, due.Add(-week).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	e.srv.cfg.Now = func() time.Time { return now }
	if res3, err := enroll(kc.token("magrathea-system", proxySA, "sa-gitlab")); err != nil {
		t.Errorf("an enrollment with a limit of the profile: %v", err)
	} else {
		wantNotAfter(t, "the proxy with a limit of its profile", res3.Msg.GetOperationalCert(), due)
	}
	e.srv.cfg.Now = time.Now
	if _, err := e.state.Exec(`UPDATE profiles SET confirm_ms = NULL WHERE name = 'k8s-prod'`); err != nil {
		t.Fatal(err)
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

// TestK8sLimits (S-340, S-341, S-348, S-350, S-356 of SR-2026-12-15): only refused calls count for the limit of a
// source, so a valid token passes from a source with many refused tokens; each refused token is a metric, and an
// audit event with a limit for each cluster (also the alert of an unknown key ID); the same token with the same key
// again is a retry; the limits of the operator of a cluster and of the enrollments of a publication.
func TestK8sLimits(t *testing.T) {
	x := newK8sTestEnv(t)
	e, kc, client, cluster := x.e, x.kc, x.client, x.cluster
	ctx := context.Background()
	e.srv.limits.k8sSource = &ratelimit.Bucket{Burst: 2, Every: time.Hour}
	e.srv.limits.k8sCluster = &ratelimit.Bucket{Burst: 3, Every: time.Hour}
	e.srv.limits.k8sEnroll = &ratelimit.Bucket{Burst: 1, Every: time.Hour}
	e.srv.limits.k8sAudit = &ratelimit.Bucket{Burst: 2, Every: time.Hour}
	opKey, _, _ := sign.GenerateEd25519()
	login := func(tok string, key sign.Signer) (*signv1.Signed, error) {
		r, err := client.Login(ctx, connect.NewRequest(&apiv1.K8SServiceLoginRequest{ClusterId: cluster.Id, Token: tok,
			PublicKey: key.Public().Key}))
		if err != nil {
			return nil, err
		}
		return r.Msg.GetSession(), nil
	}
	// S-340: two refused tokens, then the limit of the source; a valid token still passes.
	for i, want := range []connect.Code{connect.CodePermissionDenied, connect.CodePermissionDenied,
		connect.CodeResourceExhausted} {
		if _, err := login(kc.token("magrathea-system", "other", "x"), opKey); connect.CodeOf(err) != want {
			t.Errorf("refused token %d: %v, want %v", i, err, want)
		}
	}
	opToken := kc.token("magrathea-system", "magrathea-operator", "sa-op")
	session, err := login(opToken, opKey)
	if err != nil {
		t.Fatalf("a valid token from a source with refused tokens: %v", err)
	}
	// S-350: the same token with the same key again is a retry; with another key it is refused.
	if _, err := login(opToken, opKey); err != nil {
		t.Errorf("a retry with the same token and key: %v", err)
	}
	other, _, _ := sign.GenerateEd25519()
	if _, err := login(opToken, other); err == nil {
		t.Error("the token with another key was accepted")
	}
	// S-356: the limit of the operator of the cluster (3: two logins and one query).
	query := func() error {
		q, _ := sign.SignMessage(sign.PurposeK8sQuery, &apiv1.K8SClusterQuery{Version: 1, NetworkId: e.net.NetworkID,
			ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli()}, opKey)
		_, err := client.GetCluster(ctx, connect.NewRequest(&apiv1.K8SServiceGetClusterRequest{Session: session, Query: q}))
		return err
	}
	if err := query(); err != nil {
		t.Fatal(err)
	}
	if err := query(); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("over the limit of the cluster: %v", err)
	}
	// S-341, S-348: the refused tokens are metrics; the audit events and the alerts of an unknown key ID have a limit.
	kc.kid = "k9"
	e.srv.limits.k8sSource = &ratelimit.Bucket{Burst: 100, Every: time.Second}
	for range 5 {
		if _, err := login(kc.token("magrathea-system", "magrathea-operator", "sa-op"), opKey); connect.CodeOf(err) !=
			connect.CodeUnauthenticated {
			t.Errorf("a token of an unknown key: %v", err)
		}
	}
	kc.kid = ""
	acts := e.auditActions()
	refused, alerts := 0, 0
	for _, a := range acts {
		switch a {
		case auditK8sRefused:
			refused++
		case auditK8sUnknownKey:
			alerts++
		}
	}
	if refused != 2 || alerts != 2 {
		t.Errorf("the audit events of refused tokens: %d refused, %d alerts (limit 2 each): %v", refused, alerts, acts)
	}
	var m dto.Metric
	if err := e.srv.metrics.k8sRefused.WithLabelValues(cluster.Id).Write(&m); err != nil || m.GetCounter().GetValue() != 9 {
		t.Errorf("the metric of the refused tokens: %v, %v", m.GetCounter().GetValue(), err)
	}
	// S-356: the limit of the enrollments of a publication (1).
	pubID := mustID(ids.Publication)
	pub := &raftv1.PublishService{Id: pubID, ClusterId: cluster.Id, Namespace: "tools", Service: "gitlab",
		ServiceUid: "svc-1", ServiceAccount: ids.K8sProxyName(pubID), ServiceAccountUid: "sa-gitlab",
		Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}}}
	e.srv.limits.k8sCluster = &ratelimit.Bucket{Burst: 100, Every: time.Second}
	r, _ := sign.SignMessage(sign.PurposeK8sRequest, &raftv1.K8SRequest{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), Change: &raftv1.K8SRequest_Publish{Publish: pub}}, opKey)
	if _, err := client.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: session, Request: r})); err != nil {
		t.Fatal(err)
	}
	enroll := func() error {
		nk, _ := ecdh.X25519().GenerateKey(rand.Reader)
		dk, _, _ := sign.GenerateEd25519()
		_, err := client.EnrollProxy(ctx, connect.NewRequest(&apiv1.K8SServiceEnrollProxyRequest{PublicationId: pubID,
			Token: kc.token("magrathea-system", ids.K8sProxyName(pubID), "sa-gitlab"), NebulaPubkey: nk.PublicKey().Bytes(),
			SigningPubkey: dk.Public().Key}))
		return err
	}
	if err := enroll(); err != nil {
		t.Fatal(err)
	}
	if err := enroll(); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("over the limit of the enrollments: %v", err)
	}
}

// TestK8sNameResults: GetCluster and ListK8sClusters give the result of each extra name, and the names that wait with
// their source namespace (plan 59 §3.7); the audit event has the names with their sources.
func TestK8sNameResults(t *testing.T) {
	x := newK8sTestEnv(t)
	e, owner, kc, cluster, client := x.e, x.owner, x.kc, x.cluster, x.client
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
	session := login.Msg.GetSession()
	pubID := mustID(ids.Publication)
	src := func(name string) *raftv1.K8SExtraName {
		return &raftv1.K8SExtraName{Name: name, SourceKind: "service", SourceNamespace: "tools", SourceObject: "gitlab"}
	}
	pub := &raftv1.PublishService{Id: pubID, ClusterId: cluster.Id, Namespace: "tools", Service: "gitlab",
		ServiceUid: "svc-1", ServiceAccount: ids.K8sProxyName(pubID), ServiceAccountUid: "sa-gitlab",
		Ports: []*raftv1.K8SPort{{Protocol: "tcp", Port: 443}},
		Names: []*raftv1.K8SExtraName{src("gitlab"), src("gitlab-ci.prod"), src("wiki.prod")}}
	r, err := sign.SignMessage(sign.PurposeK8sRequest, &raftv1.K8SRequest{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), Change: &raftv1.K8SRequest_Publish{Publish: pub}}, opKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: session, Request: r})); err != nil {
		t.Fatal(err)
	}
	q, _ := sign.SignMessage(sign.PurposeK8sQuery, &apiv1.K8SClusterQuery{Version: 1, NetworkId: e.net.NetworkID,
		ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli()}, opKey)
	got, err := client.GetCluster(ctx, connect.NewRequest(&apiv1.K8SServiceGetClusterRequest{Session: session, Query: q}))
	if err != nil {
		t.Fatal(err)
	}
	text := func(rs []*apiv1.K8SNameResult) string {
		var out []string
		for _, r := range rs {
			out = append(out, strings.TrimSpace(r.GetName().GetName()+" "+r.GetResult()+" "+r.GetReason()))
		}
		return strings.Join(out, ", ")
	}
	want := "gitlab waiting NamePending, gitlab-ci.prod applied, wiki.prod refused NameNotPermitted"
	if ps := got.Msg.GetPublications(); len(ps) != 1 || text(ps[0].GetNameResults()) != want ||
		!slices.Contains(ps[0].GetNames(), "gitlab-ci.prod.home.internal") {
		t.Errorf("GetCluster: %v", got.Msg.GetPublications())
	}
	if p := got.Msg.GetPending(); len(p) != 1 || p[0].GetReason() != "NamePending" || p[0].GetSourceNamespace() != "tools" {
		t.Errorf("the waiting names %v", p)
	}
	// The admin view has the waiting request: the approval is the same operation.
	var user string
	if err := e.state.QueryRow(`SELECT owner_user_id FROM devices WHERE id = ?`, owner.id).Scan(&user); err != nil {
		t.Fatal(err)
	}
	sctx := context.WithValue(ctx, sessionKey{}, &signv1.Session{UserId: user, ExpiresMs: time.Now().Add(time.Hour).UnixMilli()})
	list, err := (&adminService{e.srv}).ListK8SClusters(sctx, connect.NewRequest(&apiv1.ListK8SClustersRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	cl := list.Msg.GetClusters()
	if len(cl) != 1 || len(cl[0].GetPending()) != 1 || len(cl[0].GetPending()[0].GetRequest().GetNames()) != 1 ||
		text(cl[0].GetPublications()[0].GetNameResults()) != want {
		t.Fatalf("ListK8sClusters: %v", cl)
	}
	if res := e.changeSet(owner, op(cl[0].GetPending()[0].GetRequest())); res.Rejected() {
		t.Fatal(res.Reason)
	}
	got, err = client.GetCluster(ctx, connect.NewRequest(&apiv1.K8SServiceGetClusterRequest{Session: session, Query: q}))
	if err != nil || !strings.HasPrefix(text(got.Msg.GetPublications()[0].GetNameResults()), "gitlab applied") {
		t.Errorf("after the approval: %v, %v", got, err)
	}
	var n int
	if err := e.local.QueryRow(`SELECT count(*) FROM local_audit_events WHERE instr(payload, ?) > 0`,
		"wiki.prod (service tools/gitlab)").Scan(&n); err != nil || n != 1 {
		t.Errorf("the audit event with the names: %d, %v", n, err)
	}

	// Plan 59 §3.1: a request that changes only the names uses the second limit, not the limit of the cluster.
	submit := func(p *raftv1.PublishService) error {
		r, err := sign.SignMessage(sign.PurposeK8sRequest, &raftv1.K8SRequest{Version: 1, NetworkId: e.net.NetworkID,
			ClusterId: cluster.Id, TimeMs: time.Now().UnixMilli(), Change: &raftv1.K8SRequest_Publish{Publish: p}}, opKey)
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Submit(ctx, connect.NewRequest(&apiv1.K8SServiceSubmitRequest{Session: session, Request: r}))
		return err
	}
	e.srv.limits.k8sCluster = &ratelimit.Bucket{Burst: 0, Every: time.Hour}
	e.srv.limits.k8sNames = &ratelimit.Bucket{Burst: 1, Every: time.Hour}
	fewer := proto.CloneOf(pub)
	fewer.Names = fewer.Names[:2]
	if err := submit(fewer); err != nil {
		t.Errorf("a change of only the names over the limit of the cluster: %v", err)
	}
	ports := proto.CloneOf(fewer)
	ports.Ports = append(ports.Ports, &raftv1.K8SPort{Protocol: "tcp", Port: 80})
	if err := submit(ports); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("a change of the ports over the limit of the cluster: %v", err)
	}
	if err := submit(pub); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("a change of only the names over the second limit: %v", err)
	}
}
