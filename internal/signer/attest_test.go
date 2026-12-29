package signer

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	signerv1 "github.com/scm2342/magrathea/gen/magrathea/signer/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// k8sTestToken is a ServiceAccount token of the ServiceAccount ns/sa (UID uid) in the pod pod, signed by key.
func k8sTestToken(t *testing.T, key *ecdsa.PrivateKey, now time.Time, ns, sa, uid, pod string) string {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "k1"})
	c, _ := json.Marshal(map[string]any{"iss": "https://kubernetes.default.svc", "aud": "magrathea:net_1",
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "kubernetes.io": map[string]any{
			"namespace": ns, "serviceaccount": map[string]any{"name": sa, "uid": uid},
			"pod": map[string]any{"name": pod, "uid": "uid-" + pod}, "node": map[string]any{"name": "k1"}}})
	in := enc(h) + "." + enc(c)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + enc(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// TestGuardAttestK8s (S-331, S-333 of SR-2026-12-15): the signer signs the session of an operator only with a valid
// token of the ServiceAccount of the operator in the entitlement of the cluster, and the statement of an enrollment
// only with a valid token of the ServiceAccount of the publication, for this node, the time of the signer and the
// fields of the token. The node key does not sign these purposes through Sign. Each token gives one statement for
// one key; the certificate of that key follows with the same token.
func TestGuardAttestK8s(t *testing.T) {
	var vs []voter
	for _, id := range []string{"nod_1", "nod_2", "nod_3"} {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		vs = append(vs, voter{id, s})
	}
	dir := t.TempDir()
	g := newGuard(dir, func() []byte { return vs[0].s.Public().Key })
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	g.now = func() time.Time { return now }
	required, fp := chain(t, true, vs...)
	if err := os.WriteFile(filepath.Join(dir, FingerprintFile), []byte(hex.EncodeToString(fp)), 0o644); err != nil {
		t.Fatal(err)
	}
	cluster, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	raw, _ := cluster.PublicKey.Bytes()
	jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "kid": "k1", "crv": "P-256",
		"x": enc(raw[1:33]), "y": enc(raw[33:])}}})
	signAll := func(e *raftv1.Entitlement, voters []voter) []*signv1.Signed {
		var out []*signv1.Signed
		for _, v := range voters {
			c := proto.Clone(e).(*raftv1.Entitlement)
			c.VoterId, c.TimeMs, c.ValidUntilMs = v.id, now.UnixMilli(), now.Add(time.Hour).UnixMilli()
			s, err := sign.SignMessage(sign.PurposeEntitlement, c, v.s)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	clusterSigs := signAll(&raftv1.Entitlement{Version: 1, NetworkId: "net_1", SubjectId: "k8c_1", Kind: "k8s-cluster",
		K8SIssuer: "https://kubernetes.default.svc", K8SAudience: "magrathea:net_1", K8SJwks: jwks,
		K8SNamespace: "magrathea-system", K8SServiceAccount: "magrathea-operator"}, vs[:2])
	pubSigs := signAll(&raftv1.Entitlement{Version: 1, NetworkId: "net_1", SubjectId: "k8p_1", Kind: "k8s-proxy",
		Name: "gitlab.tools.prod.home.internal", Networks: []string{"10.87.0.17/16", "fd00::11/64"},
		Groups: []string{"k8s-prod", "mg:service"}, Operational: true, MaxLifetimeMs: time.Hour.Milliseconds(),
		K8SIssuer: "https://kubernetes.default.svc", K8SAudience: "magrathea:net_1", K8SJwks: jwks,
		K8SNamespace: "magrathea-system", K8SServiceAccount: "mg-k8p-1", K8SServiceAccountUid: "sa-1",
		K8SService: "gitlab.tools.prod"}, vs[:2])
	operatorToken := func(pod string) string {
		return k8sTestToken(t, cluster, now, "magrathea-system", "magrathea-operator", "op-1", pod)
	}
	proxyToken := func(pod string) string {
		return k8sTestToken(t, cluster, now, "magrathea-system", "mg-k8p-1", "sa-1", pod)
	}
	opKey := make([]byte, 32)
	session := func(pod string) *signv1.K8SSession {
		return &signv1.K8SSession{Version: 1, SessionId: "ses_1", NetworkId: "net_1", ClusterId: "k8c_1", PublicKey: opKey,
			IssuerNodeId: "nod_1", IssuedMs: now.UnixMilli(), ExpiresMs: now.Add(time.Hour).UnixMilli(),
			Pod: "magrathea-system/" + pod, PodUid: "uid-" + pod, KubernetesNode: "k1"}
	}
	attest := func(body proto.Message, token string, sigs []*signv1.Signed) error {
		raw, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := &signerv1.AttestK8SRequest{Token: token, Manifests: required, Entitlements: sigs}
		if _, ok := body.(*signv1.K8SSession); ok {
			r.Session = raw
		} else {
			r.Enrollment = raw
		}
		_, _, err = g.attestK8s(r)
		return err
	}
	// The session of the operator.
	if err := attest(session("op-a"), operatorToken("op-a"), clusterSigs); err != nil {
		t.Fatalf("a valid session: %v", err)
	}
	signingKey := bytes.Repeat([]byte{7}, 32)
	enrollment := func(tok, pod string, key []byte) *signv1.K8SEnrollment {
		d := sha256.Sum256([]byte(tok[:strings.LastIndexByte(tok, '.')]))
		return &signv1.K8SEnrollment{Version: 1, NetworkId: "net_1", NodeId: "nod_1", PublicationId: "k8p_1",
			NebulaPubkey: key, SigningPubkey: signingKey, TokenHash: d[:], TokenIatMs: now.Unix() * 1000,
			TokenExpMs: now.Add(10*time.Minute).Unix() * 1000, Namespace: "magrathea-system", ServiceAccount: "mg-k8p-1",
			ServiceAccountUid: "sa-1", Pod: pod, PodUid: "uid-" + pod, KubernetesNode: "k1", TimeMs: now.UnixMilli()}
	}
	newKey := func() []byte {
		k := make([]byte, 32)
		_, _ = rand.Read(k)
		return k
	}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"a session with the token of a proxy": {attest(session("p-a"), proxyToken("p-a"), clusterSigs),
			"ServiceAccount of the entitlement"},
		"a session of another node": {func() error {
			s := session("op-b")
			s.IssuerNodeId = "nod_2"
			return attest(s, operatorToken("op-b"), clusterSigs)
		}(), "this node"},
		"a session of another pod": {attest(session("op-c"), operatorToken("op-d"), clusterSigs), "pod"},
		"a session of 2 hours": {func() error {
			s := session("op-e")
			s.ExpiresMs = now.Add(2 * time.Hour).UnixMilli()
			return attest(s, operatorToken("op-e"), clusterSigs)
		}(), "times"},
		"a session with one voter": {attest(session("op-f"), operatorToken("op-f"), clusterSigs[:1]), "no entitlement"},
		"a session with the entitlement of a publication": {attest(session("op-g"), operatorToken("op-g"), pubSigs),
			"no entitlement"},
		"an enrollment with the token of the operator": {func() error {
			tok := operatorToken("op-h")
			return attest(enrollment(tok, "op-h", newKey()), tok, pubSigs)
		}(), "ServiceAccount of the entitlement"},
		"an enrollment with another token hash": {func() error {
			tok := proxyToken("p-i")
			e := enrollment(proxyToken("p-other"), "p-i", newKey())
			return attest(e, tok, pubSigs)
		}(), "not the one of the token"},
		"an enrollment of another node": {func() error {
			tok := proxyToken("p-j")
			e := enrollment(tok, "p-j", newKey())
			e.NodeId = "nod_3"
			return attest(e, tok, pubSigs)
		}(), "this node"},
		"both": {func() error {
			_, _, err := g.attestK8s(&signerv1.AttestK8SRequest{Session: []byte{1}, Enrollment: []byte{1}})
			return err
		}(), "exactly one"},
	} {
		if c.err == nil || !strings.Contains(c.err.Error(), c.want) || !errors.Is(c.err, errNoEntitlement) {
			t.Errorf("%s: %v, want %q", name, c.err, c.want)
		}
	}
	// The enrollment of a proxy, then the certificate of its key with the same token; another key: refused.
	tok := proxyToken("p-0")
	key := newKey()
	if err := attest(enrollment(tok, "p-0", key), tok, pubSigs); err != nil {
		t.Fatalf("a valid enrollment: %v", err)
	}
	if err := attest(enrollment(tok, "p-0", newKey()), tok, pubSigs); err == nil || !strings.Contains(err.Error(), "used before") {
		t.Errorf("the token for another key: %v", err)
	}
	// Plan 66 §5: the token is bound to the Nebula key and the signing key of the statement ServiceIdKey.
	request := func(k, signing []byte, service string) *signerv1.IssueRequest {
		return &signerv1.IssueRequest{Name: "gitlab.tools.prod.home.internal",
			Networks: []string{"10.87.0.17/16", "fd00::11/64"}, Groups: []string{"k8s-prod", "mg:service"}, PublicKey: k,
			Kind: "k8s-proxy", SubjectId: "k8p_1", LifetimeMs: time.Hour.Milliseconds(), Manifests: required,
			Entitlements: pubSigs, K8SToken: tok, Serviceid: &signerv1.ServiceIdRequest{SigningPubkey: signing,
				Service: service, PublicationId: "k8p_1"}}
	}
	issue := func(k []byte) error { return g.check(request(k, signingKey, "gitlab.tools.prod")) }
	if err := g.check(request(key, bytes.Repeat([]byte{8}, 32), "gitlab.tools.prod")); err == nil ||
		!strings.Contains(err.Error(), "used before") {
		t.Errorf("the certificate of the enrolled key with another signing key: %v", err)
	}
	if err := issue(key); err != nil {
		t.Errorf("the certificate of the enrolled key: %v", err)
	}
	if err := issue(newKey()); err == nil || !strings.Contains(err.Error(), "used before") {
		t.Errorf("the certificate of another key with the token: %v", err)
	}
	// The statement: the field service of the entitlement of the publication, else none.
	if st, err := g.serviceID(request(key, signingKey, "gitlab.tools.prod"), now, now.Add(time.Hour)); err != nil ||
		st.GetService() != "gitlab.tools.prod" || st.GetNodeId() != "nod_1" || !bytes.Equal(st.GetSigningPubkey(), signingKey) {
		t.Errorf("the statement of the proxy: %v, %v", st, err)
	}
	if _, err := g.serviceID(request(key, signingKey, "wiki.tools.prod"), now, now.Add(time.Hour)); !errors.Is(err, errNoStatement) {
		t.Errorf("the statement for another field service: %v", err)
	}
	// Plan 73 §13 d3: the enrollment of an instance of a workload class with the token of its ServiceAccount, against
	// the entitlement of the class (kind k8s-workload). The entitlement of the class gives no certificate.
	classSigs := signAll(&raftv1.Entitlement{Version: 1, NetworkId: "net_1", SubjectId: "wlc_1", Kind: "k8s-workload",
		Name: "app", K8SIssuer: "https://kubernetes.default.svc", K8SAudience: "magrathea:net_1", K8SJwks: jwks,
		K8SNamespace: "apps", K8SServiceAccount: "api", K8SServiceAccountUid: "sa-2"}, vs[:2])
	appToken := func(pod string) string { return k8sTestToken(t, cluster, now, "apps", "api", "sa-2", pod) }
	instance := func(tok, pod string, key []byte) *signv1.K8SEnrollment {
		e := enrollment(tok, pod, key)
		e.PublicationId, e.WorkloadClassId, e.Namespace, e.ServiceAccount, e.ServiceAccountUid = "", "wlc_1", "apps",
			"api", "sa-2"
		return e
	}
	wtok, wkey := appToken("app-0"), newKey()
	if err := attest(instance(wtok, "app-0", wkey), wtok, classSigs); err != nil {
		t.Fatalf("a valid enrollment of an instance: %v", err)
	}
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"the token for another key": {attest(instance(wtok, "app-0", newKey()), wtok, classSigs), "used before"},
		"the entitlement of a publication": {func() error {
			tok := appToken("app-1")
			return attest(instance(tok, "app-1", newKey()), tok, pubSigs)
		}(), "no entitlement"},
		"the token of the proxy": {func() error {
			tok := proxyToken("app-2")
			e := instance(tok, "app-2", newKey())
			e.Namespace, e.ServiceAccount, e.ServiceAccountUid = "magrathea-system", "mg-k8p-1", "sa-1"
			return attest(e, tok, classSigs)
		}(), "ServiceAccount of the entitlement"},
		"a publication and a class": {func() error {
			tok := appToken("app-3")
			e := instance(tok, "app-3", newKey())
			e.PublicationId = "k8p_1"
			return attest(e, tok, classSigs)
		}(), "a publication and of a workload class"},
		"a certificate of the class entitlement": {g.check(&signerv1.IssueRequest{Name: "app", PublicKey: wkey,
			Kind: "k8s-workload", SubjectId: "wlc_1", LifetimeMs: time.Hour.Milliseconds(), Manifests: required,
			Entitlements: classSigs, K8SToken: wtok}), "0 of 3 voters"},
	} {
		if c.err == nil || !strings.Contains(c.err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, c.err, c.want)
		}
	}

	// The node key does not sign the statements through Sign (the server process).
	_, priv, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []sign.Purpose{sign.PurposeK8sSession, sign.PurposeK8sEnrollment} {
		if _, err := sign.SignMessage(p, session("x"), NodeSigner(priv)); !errors.Is(err, ErrPurpose) {
			t.Errorf("the node signer signs %s: %v", p, err)
		}
	}
}
