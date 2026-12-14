package signer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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

// TestGuardK8sProxy (plan 56 §5.5): the certificate of the proxy of a publication needs a majority on the entitlement
// of the publication and a valid ServiceAccount token of it; each key is permitted (no new signature for a restart);
// each token is good for one certificate; another ServiceAccount, another key of the cluster, another name or more
// groups are refused.
func TestGuardK8sProxy(t *testing.T) {
	var vs []voter
	for _, id := range []string{"nod_1", "nod_2", "nod_3"} {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		vs = append(vs, voter{id, s})
	}
	dir := t.TempDir()
	g := newGuard(dir, nil)
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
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
	content := &raftv1.Entitlement{Version: 1, NetworkId: "net_1", SubjectId: "k8p_1", Kind: "k8s-proxy",
		Name: "gitlab.tools.prod.home.internal", Networks: []string{"10.87.0.17/16", "fd00::11/64"},
		Groups: []string{"db", "k8s-prod", "mg:service"}, Operational: true, MaxLifetimeMs: time.Hour.Milliseconds(),
		K8SIssuer: "https://kubernetes.default.svc", K8SAudience: "magrathea:net_1", K8SJwks: jwks,
		K8SNamespace: "magrathea-system", K8SServiceAccount: "proxy-gitlab", K8SServiceAccountUid: "sa-1"}
	var sigs []*signv1.Signed
	for _, v := range vs[:2] {
		e := proto.Clone(content).(*raftv1.Entitlement)
		e.VoterId, e.TimeMs, e.ValidUntilMs = v.id, now.UnixMilli(), now.Add(time.Hour).UnixMilli()
		s, err := sign.SignMessage(sign.PurposeEntitlement, e, v.s)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, s)
	}
	n := 0
	token := func(key *ecdsa.PrivateKey, sa string) string {
		n++ // a new token each time (another pod)
		h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "k1"})
		c, _ := json.Marshal(map[string]any{"iss": "https://kubernetes.default.svc", "aud": "magrathea:net_1",
			"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(), "kubernetes.io": map[string]any{
				"namespace": "magrathea-system", "serviceaccount": map[string]any{"name": "proxy-gitlab", "uid": sa},
				"pod": map[string]any{"name": "p", "uid": strings.Repeat("u", n)}}})
		in := enc(h) + "." + enc(c)
		d := sha256.Sum256([]byte(in))
		r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return in + "." + enc(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
	}
	req := func(tok string) *signerv1.IssueRequest {
		key := make([]byte, 32)
		_, _ = rand.Read(key)
		return &signerv1.IssueRequest{Name: content.Name, Networks: content.Networks, Groups: content.Groups,
			PublicKey: key, Kind: "k8s-proxy", SubjectId: "k8p_1", LifetimeMs: time.Hour.Milliseconds(), Manifests: required,
			Entitlements: sigs, K8SToken: tok}
	}
	good := token(cluster, "sa-1")
	if err := g.check(req(good)); err != nil {
		t.Fatalf("a valid proxy: %v", err)
	}
	if err := g.check(req(good)); err == nil || !strings.Contains(err.Error(), "used before") {
		t.Errorf("the same token again: %v", err)
	}
	if err := g.check(req(token(cluster, "sa-1"))); err != nil {
		t.Errorf("a restart with a new key and token: %v", err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, c := range map[string]struct {
		r    *signerv1.IssueRequest
		want string
	}{
		"another ServiceAccount": {req(token(cluster, "sa-2")), "ServiceAccount of the publication"},
		"another cluster key":    {req(token(other, "sa-1")), "the token"},
		"no token":               {req(""), "the token"},
		"another name": {func() *signerv1.IssueRequest {
			r := req(token(cluster, "sa-1"))
			r.Name = "wiki.tools.prod.home.internal"
			return r
		}(), "not the one of the publication"},
		"mg:member": {func() *signerv1.IssueRequest {
			r := req(token(cluster, "sa-1"))
			r.Groups = []string{"db", "k8s-prod", "mg:member"}
			return r
		}(), "not the one of the publication"},
		"one voter": {func() *signerv1.IssueRequest {
			r := req(token(cluster, "sa-1"))
			r.Entitlements = sigs[:1]
			return r
		}(), "no entitlement"},
		"longer": {func() *signerv1.IssueRequest {
			r := req(token(cluster, "sa-1"))
			r.LifetimeMs = 2 * time.Hour.Milliseconds()
			return r
		}(), "lifetime"},
	} {
		if err := g.check(c.r); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}
