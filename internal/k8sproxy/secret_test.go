package k8sproxy

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/k8sapi"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

// TestSecretStore: an empty Secret has no keys; the proxy saves new keys; the next start loads the same keys.
func TestSecretStore(t *testing.T) {
	var mu sync.Mutex
	stored := []byte(`{"metadata":{"name":"proxy-k8p-1","namespace":"magrathea-system","resourceVersion":"1"}}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/api/v1/namespaces/magrathea-system/secrets/proxy-k8p-1" {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write(stored)
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			var s k8sapi.Secret
			if json.Unmarshal(b, &s) != nil || s.Metadata.ResourceVersion != "1" {
				http.Error(w, `{"message":"conflict"}`, http.StatusConflict)
				return
			}
			stored = b
		}
	}))
	defer srv.Close()
	s := &SecretStore{API: &k8sapi.Client{Base: srv.URL, HTTP: srv.Client()}, Namespace: "magrathea-system", Name: "proxy-k8p-1"}
	ctx := context.Background()
	if k, err := s.Load(ctx); err != nil || k != nil {
		t.Fatalf("an empty Secret: %v, %v", k, err)
	}
	k, _ := NewKeys()
	if err := s.Save(ctx, k); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(ctx)
	if err != nil || string(got.Nebula) != string(k.Nebula) || !got.Signing.Equal(k.Signing) {
		t.Errorf("the keys again: %v", err)
	}
	if _, err := (&SecretStore{API: s.API, Namespace: "other", Name: "x"}).Load(ctx); !k8sapi.IsNotFound(err) {
		t.Errorf("another Secret: %v", err)
	}
}

// memStore is a KeyStore in memory.
type memStore struct {
	mu sync.Mutex
	k  *Keys
}

func (s *memStore) Load(context.Context) (*Keys, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.k == nil {
		return nil, nil
	}
	c := *s.k
	return &c, nil
}

func (s *memStore) Save(_ context.Context, k *Keys) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := *k
	s.k = &c
	return nil
}

// TestRestore (plan 56 §9.3, keys: secret): the proxy saves the enrollment with the keys; at a restart it starts with
// the stored certificate, without a server node. An expired certificate, a certificate for other keys or a chain of
// another network make it enroll again.
func TestRestore(t *testing.T) {
	now := time.Now()
	ca, err := pki.NewCA("test", 4*time.Hour, now.Add(-2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	root, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	voter, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	body, err := manifest.First(&signv1.Manifest{NetworkId: "net_1", RootPubkey: root.Public().Key,
		Nodes: []*signv1.ManifestNode{{Id: "nod_1", Role: signv1.ManifestNode_ROLE_VOTER, ApiPubkey: voter.Public().Key,
			CaCertificate: []byte("ca\n")}}})
	if err != nil {
		t.Fatal(err)
	}
	v1, err := sign.Sign(sign.PurposeManifest, body, root)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Publication: "k8p_1", Keys: "secret"}
	store := &memStore{}
	newProxy := func(fp []byte) *Proxy {
		return &Proxy{cfg: cfg, log: slog.New(slog.NewTextHandler(io.Discard, nil)), store: store, now: time.Now, fp: fp}
	}
	issue := func(k *Keys, life time.Duration, at time.Time) []byte {
		pub, _ := k.NebulaPublic()
		c, err := ca.Issue(pki.HostCertRequest{Name: "web.k8s", Networks: []netip.Prefix{netip.MustParsePrefix("10.87.0.17/16")},
			Groups: []string{"mg:service"}, PublicKey: pub, Lifetime: life}, at)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := c.MarshalPEM()
		return b
	}
	fp := manifest.Fingerprint(v1)
	ctx := context.Background()

	// The first start: new keys, an enrollment, the state in the store.
	p := newProxy(fp)
	if err := p.loadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if p.restore() {
		t.Fatal("restore without a state")
	}
	res := &apiv1.K8SServiceEnrollProxyResponse{DeviceId: "dev_1", OperationalCert: issue(p.keys, time.Hour, now),
		Manifests: []*signv1.Signed{v1}, Config: &apiv1.ConfigBundle{NebulaConfig: []byte("{}")}}
	if err := p.accept(res); err != nil {
		t.Fatal(err)
	}
	p.persist(ctx)
	if len(store.k.State) == 0 {
		t.Fatal("no state in the store")
	}

	// The restart: the same keys and the certificate, without a server node.
	q := newProxy(fp)
	if err := q.loadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if !q.restore() || q.device != "dev_1" || string(q.cert) != string(res.OperationalCert) {
		t.Fatalf("restore: device %q", q.device)
	}

	// Another network: the chain does not match the fingerprint.
	other := newProxy(make([]byte, 32))
	if err := other.loadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if other.restore() {
		t.Error("restore with the chain of another network")
	}

	// An expired certificate: enroll again.
	res.OperationalCert = issue(p.keys, time.Minute, now.Add(-time.Hour))
	if err := p.accept(res); err != nil {
		t.Fatal(err)
	}
	p.persist(ctx)
	r := newProxy(fp)
	if err := r.loadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if r.restore() {
		t.Error("restore with an expired certificate")
	}

	// A certificate for other keys.
	k2, _ := NewKeys()
	res.OperationalCert = issue(k2, time.Hour, now)
	b, _ := proto.Marshal(res)
	store.k.State = b
	s := newProxy(fp)
	if err := s.loadKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if s.restore() {
		t.Error("restore with a certificate for other keys")
	}
}
