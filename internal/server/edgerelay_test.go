package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/credential"
	"github.com/scm2342/magrathea/internal/edge"
)

// TestEdgeRelay (release 0.22, plan 32 §4.3): after the attachment, the credential node publishes the bundle to the
// edge (pinned TLS key) and polls it; the edge serves the discovery entry and relays a request to the node.
func TestEdgeRelay(t *testing.T) {
	e := newEnv(t, 300*time.Millisecond)
	owner := e.enroll(e.net.OwnerToken, "laptop")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := e.srv.ReportVersion(ctx, nil); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := credential.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	e.srv.credMu.Lock()
	e.srv.cfg.CredentialPub, e.srv.cfg.CredentialPriv = pub, priv
	e.srv.credMu.Unlock()

	cfg, err := edgeConfig(hex.EncodeToString(e.net.Fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	ed, err := edge.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	relay := ed.RelayHandler()
	ts := httptest.NewTLSServer(relay)
	defer ts.Close()
	spki := sha256.Sum256(ts.Certificate().RawSubjectPublicKeyInfo)
	if res := e.changeSet(owner, op(&raftv1.SetEdgeAttachment{PublicUrl: "https://join.acme.org/n/home",
		RelayUrl: ts.URL, Spki: spki[:]})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	if res := e.changeSet(owner, op(&raftv1.SetEdgeAttachment{PublicUrl: "http://join.acme.org/n/home"})); !res.Rejected() {
		t.Error("an attachment over HTTP")
	}
	e.srv.reconcileEdges(ctx)
	public := ed.PublicHandler()
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "join.acme.org"
		w := httptest.NewRecorder()
		public.ServeHTTP(w, r)
		return w
	}
	var doc edge.Discovery
	for i := 0; i < 100; i++ {
		w := get("/n/home/.well-known/magrathea")
		if w.Code == http.StatusOK && json.Unmarshal(w.Body.Bytes(), &doc) == nil && len(doc.Networks) == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(doc.Networks) != 1 || !strings.HasPrefix(doc.Networks[0].Descriptor, "MGJ1:") || doc.Networks[0].Display != "home" {
		t.Fatalf("the discovery entry: %+v", doc)
	}
	// A request through the relay: the node answers (in this step: no handler, 404).
	if w := get("/n/home/oidc/callback?state=x"); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "not available") {
		t.Errorf("the relay: %d %s", w.Code, w.Body)
	}
	// The detach stops the relay.
	if res := e.changeSet(owner, op(&raftv1.SetEdgeAttachment{PublicUrl: "https://join.acme.org/n/home", Remove: true})); res.Rejected() {
		t.Fatal(res.Reason)
	}
	e.srv.reconcileEdges(ctx)
	e.srv.edges.mu.Lock()
	n := len(e.srv.edges.running)
	e.srv.edges.mu.Unlock()
	if n != 0 {
		t.Errorf("%d relays after the detach", n)
	}
}

func edgeConfig(fp string) (*edge.Config, error) {
	return edge.ParseConfig([]byte(`
tls:
  mode: proxy
hosts:
  - name: join.acme.org
networks:
  - host: join.acme.org
    network: home
    fingerprint: ` + fp + `
limits:
  answer_wait: 10s
`))
}
