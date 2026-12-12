package edge_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/edge"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/sign"
	"google.golang.org/protobuf/proto"
)

type fixture struct {
	t      *testing.T
	e      *edge.Edge
	relay  http.Handler
	public http.Handler
	net    *server.Network
	node   sign.Signer
	// manifests are the manifests of the bundles (default: version 1 of the network).
	manifests []*signv1.Signed
}

func newFixture(t *testing.T) *fixture { t.Helper(); return newFixtureWith(t, nil) }

// newFixtureWith is newFixture with a change of the configuration.
func newFixtureWith(t *testing.T, edit func(*edge.Config)) *fixture {
	t.Helper()
	n, err := server.NewNetwork(server.NetworkParams{Name: "prod", NodeName: "n1", Endpoints: []string{"192.0.2.1:4242"},
		Cidr4: netip.MustParsePrefix("10.87.0.0/16"), OwnerLogin: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := edge.ParseConfig([]byte(`
tls:
  mode: proxy
hosts:
  - name: join.example.org
networks:
  - host: join.example.org
    network: prod
    fingerprint: ` + hex.EncodeToString(n.Fingerprint) + `
    listed: true
  - host: join.example.org
    network: dev
    fingerprint: ` + hex.EncodeToString(make([]byte, 32)) + `
`))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Limits.AnswerWait = 3 * time.Second
	if edit != nil {
		edit(cfg)
	}
	e, err := edge.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	node := sign.NewEd25519Signer(n.NodeKey)
	return &fixture{t: t, e: e, relay: e.RelayHandler(), public: e.PublicHandler(), net: n, node: node}
}

// call is a signed request of the node.
func (f *fixture) call(method, path string, body []byte, signer sign.Signer, network string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	h, err := sign.SignRequest(signer, method, path, edge.RelayNode("join.example.org", network), "", body, time.Now(), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	r.Header.Set(sign.RequestHeaderName, h)
	w := httptest.NewRecorder()
	f.relay.ServeHTTP(w, r)
	return w
}

func (f *fixture) bundle(rev uint64, edit func(*edgev1.Bundle)) []byte {
	f.t.Helper()
	ms := f.manifests
	if ms == nil {
		ms = []*signv1.Signed{f.net.Manifest}
	}
	b := &edgev1.Bundle{Version: 1, Network: "prod", Revision: rev, Manifests: ms,
		JoinDescriptor: "MGJ1:x", Methods: []string{"oidc"}, Display: "ACME", IssuerNodeId: f.net.NodeID}
	if edit != nil {
		edit(b)
	}
	s, err := sign.SignMessage(sign.PurposeEdgeBundle, b, f.node)
	if err != nil {
		f.t.Fatal(err)
	}
	out, _ := proto.Marshal(s)
	return out
}

// secondNode adds a second node to the manifests of the bundles (manifest version 2) and returns its key.
func (f *fixture) secondNode() sign.Signer {
	f.t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.t.Fatal(err)
	}
	other := sign.NewEd25519Signer(priv)
	chain, err := manifest.New(f.net.Manifest, f.net.Fingerprint)
	if err != nil {
		f.t.Fatal(err)
	}
	m := proto.Clone(chain.Current()).(*signv1.Manifest)
	m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: "nod_other", Name: "n2", Role: signv1.ManifestNode_ROLE_NONVOTER,
		ApiPubkey: other.Public().Key})
	body, err := chain.Next(m)
	if err != nil {
		f.t.Fatal(err)
	}
	s, err := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(f.net.VoteKey))
	if err != nil {
		f.t.Fatal(err)
	}
	if err := chain.Append(s); err != nil {
		f.t.Fatal(err)
	}
	f.manifests = []*signv1.Signed{f.net.Manifest, s}
	return other
}

func (f *fixture) get(path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Host = "join.example.org"
	w := httptest.NewRecorder()
	f.public.ServeHTTP(w, r)
	return w
}

// TestBundleAndDiscovery (plan 32 §4.3, §5.1): only a node of the chain of the fingerprint publishes; the discovery
// lists only the listed networks; an older bundle is refused.
func TestBundleAndDiscovery(t *testing.T) {
	f := newFixture(t)
	const put = edge.RelayPrefix + "join.example.org/prod/bundle"
	other, _, _ := sign.GenerateEd25519()
	if w := f.call(http.MethodPut, put, f.bundle(2, nil), other, "prod"); w.Code != http.StatusForbidden {
		t.Errorf("a key that is not a node: %d", w.Code)
	}
	if w := f.call(http.MethodPut, edge.RelayPrefix+"join.example.org/dev/bundle", f.bundle(2, nil), f.node, "dev"); w.Code != http.StatusBadRequest &&
		w.Code != http.StatusForbidden {
		t.Errorf("the bundle of prod for dev: %d", w.Code)
	}
	if w := f.call(http.MethodPut, put, f.bundle(2, nil), f.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatalf("publish: %d %s", w.Code, w.Body)
	}
	if w := f.call(http.MethodPut, put, f.bundle(1, nil), f.node, "prod"); w.Code != http.StatusConflict {
		t.Errorf("an older bundle: %d", w.Code)
	}
	w := f.get("/.well-known/magrathea")
	var doc edge.Discovery
	if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || len(doc.Networks) != 1 || doc.Networks[0].Network != "prod" ||
		doc.Networks[0].Edge != "https://join.example.org/n/prod" || len(doc.Networks[0].ManifestChain) != 1 {
		t.Fatalf("discovery: %s %v", w.Body, err)
	}
	if w := f.get("/n/dev/.well-known/magrathea"); w.Code != http.StatusNotFound {
		t.Errorf("a network without a bundle: %d", w.Code)
	}
	if w := f.get("/n/prod/j"); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "prod") ||
		strings.Contains(w.Body.String(), "<script") {
		t.Errorf("landing: %d", w.Code)
	}
	// Plan 40 §3.5: the landing page of the network shows the QR code of its own URL (an inline SVG, no script); the
	// page /j of a join link (the token in the fragment) shows none.
	if b := f.get("/n/prod/j").Body.String(); !strings.Contains(b, "<svg class=\"qr\"") ||
		!strings.Contains(b, "https://join.example.org/n/prod/j") {
		t.Errorf("landing without the QR code of its URL:\n%s", b)
	}
	if b := f.get("/j").Body.String(); strings.Contains(b, "<svg") {
		t.Errorf("a QR code on the page of a join link:\n%s", b)
	}
	r := httptest.NewRequest(http.MethodGet, "/.well-known/magrathea", nil)
	r.Host = "other.example.com"
	w = httptest.NewRecorder()
	f.public.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound {
		t.Errorf("an unknown host: %d", w.Code)
	}
}

// TestRelay (plan 32 §4.3): a request of a client waits until a node polls it and answers; the first answer wins; a
// redirect only to HTTPS.
func TestRelay(t *testing.T) {
	f := newFixture(t)
	other := f.secondNode()
	if w := f.call(http.MethodPut, edge.RelayPrefix+"join.example.org/prod/bundle", f.bundle(1, nil), f.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatal(w.Code)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- f.get("/n/prod/oidc/callback?state=s&code=c") }()
	var req *edgev1.RelayRequest
	for i := 0; i < 50 && req == nil; i++ {
		w := f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/poll", nil, f.node, "prod")
		resp := &edgev1.PollResponse{}
		if w.Code != http.StatusOK || proto.Unmarshal(w.Body.Bytes(), resp) != nil {
			t.Fatalf("poll: %d", w.Code)
		}
		if len(resp.GetRequests()) > 0 {
			req = resp.GetRequests()[0]
		}
	}
	if req == nil || req.GetKind() != "oidc-callback" || req.GetQuery() != "state=s&code=c" {
		t.Fatalf("the polled request: %v", req)
	}
	ans, _ := proto.Marshal(&edgev1.RelayAnswer{Status: 200, ContentType: "text/html", Body: []byte("<p>ok</p>")})
	// S-06: only the node that holds the lease of the request answers; the key of another node is refused.
	if w := f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/answer/"+req.GetId(), ans, other, "prod"); w.Code != http.StatusForbidden {
		t.Errorf("an answer with another key: %d", w.Code)
	}
	if w := f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/answer/"+req.GetId(), ans, f.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatalf("answer: %d", w.Code)
	}
	w := <-done
	body, _ := io.ReadAll(w.Body)
	if w.Code != 200 || string(body) != "<p>ok</p>" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("the client got %d %q", w.Code, body)
	}
	if w := f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/answer/"+req.GetId(), ans, f.node, "prod"); w.Code != http.StatusNotFound {
		t.Errorf("a second answer: %d", w.Code)
	}
	// A redirect that is not HTTPS.
	go func() { done <- f.get("/n/prod/oidc/callback?state=t") }()
	req = nil
	for i := 0; i < 50 && req == nil; i++ {
		w := f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/poll", nil, f.node, "prod")
		resp := &edgev1.PollResponse{}
		_ = proto.Unmarshal(w.Body.Bytes(), resp)
		if len(resp.GetRequests()) > 0 {
			req = resp.GetRequests()[0]
		}
	}
	ans, _ = proto.Marshal(&edgev1.RelayAnswer{Location: "http://evil.example.com/"})
	f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/answer/"+req.GetId(), ans, f.node, "prod")
	if w := <-done; w.Code != http.StatusBadGateway {
		t.Errorf("a redirect to HTTP: %d", w.Code)
	}
	// Without an answer: 503 after the wait.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/n/prod/oidc/callback?state=late&code=c", nil)
	r.Host = "join.example.org"
	rec := httptest.NewRecorder()
	f.public.ServeHTTP(rec, r)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no answer: %d", rec.Code)
	}
}

// TestACMEConfig (plan 32 §8.1, §12.5): the mode acme needs the terms and the state directory; the defaults.
func TestACMEConfig(t *testing.T) {
	base := "hosts:\n  - name: join.example.org\ntls:\n  mode: acme\n"
	if _, err := edge.ParseConfig([]byte(base + "  acme:\n    state_dir: /var/lib/x\n")); err == nil ||
		!strings.Contains(err.Error(), "accept_terms") {
		t.Errorf("without the terms: %v", err)
	}
	if _, err := edge.ParseConfig([]byte(base + "  acme:\n    accept_terms: true\n    state_dir: /x\n    directory: http://ca/dir\n")); err == nil {
		t.Error("a directory over HTTP")
	}
	c, err := edge.ParseConfig([]byte(base + "  acme:\n    accept_terms: true\n    state_dir: /var/lib/x\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a := c.TLS.ACME; a.Directory != edge.LetsEncrypt || a.HTTPListen != ":80" || c.Listen != ":443" {
		t.Errorf("the defaults: %+v %s", a, c.Listen)
	}
}

// TestScimRelay (release 0.23, plan 32 §13.1): a SCIM request without a known token gets 401 at the edge; with the
// token of the bundle, the node gets it (all paths below the base, the token in the relay request).
func TestScimRelay(t *testing.T) {
	f := newFixture(t)
	sum := sha256.Sum256([]byte("mgscim_good"))
	if w := f.call(http.MethodPut, edge.RelayPrefix+"join.example.org/prod/bundle", f.bundle(1, func(b *edgev1.Bundle) {
		b.ScimTokenHashes = [][]byte{sum[:]}
	}), f.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatal(w.Code)
	}
	scim := func(method, path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(`{"active":false}`))
		r.Host = "join.example.org"
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		f.public.ServeHTTP(w, r)
		return w
	}
	for _, tok := range []string{"", "mgscim_bad"} {
		if w := scim(http.MethodGet, "/n/prod/scim/v2/Users", tok); w.Code != http.StatusUnauthorized {
			t.Errorf("token %q: %d", tok, w.Code)
		}
	}
	if w := scim(http.MethodGet, "/n/prod/scim/v2x/Users", "mgscim_good"); w.Code != http.StatusNotFound {
		t.Errorf("a path that only starts with the base: %d", w.Code)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- scim(http.MethodPatch, "/n/prod/scim/v2/Users/usr_1", "mgscim_good") }()
	var req *edgev1.RelayRequest
	for i := 0; i < 50 && req == nil; i++ {
		w := f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/poll", nil, f.node, "prod")
		resp := &edgev1.PollResponse{}
		_ = proto.Unmarshal(w.Body.Bytes(), resp)
		if len(resp.GetRequests()) > 0 {
			req = resp.GetRequests()[0]
		}
	}
	// S-06: the token does not cross the relay; the node gets its SHA-256.
	if req == nil || req.GetKind() != "scim" || req.GetMethod() != http.MethodPatch || req.GetBearer() != "" ||
		!bytes.Equal(req.GetBearerHash(), sum[:]) || req.GetPath() != "/n/prod/scim/v2/Users/usr_1" {
		t.Fatalf("the polled request: %v", req)
	}
	ans, _ := proto.Marshal(&edgev1.RelayAnswer{Status: 200, ContentType: "application/scim+json", Body: []byte(`{}`)})
	f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/answer/"+req.GetId(), ans, f.node, "prod")
	if w := <-done; w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/scim+json") {
		t.Errorf("the answer: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
}

// TestQueueQuota (S-14, M-2 of the second assessment of 2026-12-01): the callbacks (no authentication) can not use the
// places of SCIM and back-channel logout; the path access has no route; the rate limit is also before the relay API
// on the public listener.
func TestQueueQuota(t *testing.T) {
	f := newFixtureWith(t, func(c *edge.Config) { c.Limits.Waiting, c.Limits.Rate, c.Limits.Burst = 4, 1000, 1000 })
	sum := sha256.Sum256([]byte("mgscim_good"))
	if w := f.call(http.MethodPut, edge.RelayPrefix+"join.example.org/prod/bundle", f.bundle(1, func(b *edgev1.Bundle) {
		b.ScimTokenHashes = [][]byte{sum[:]}
	}), f.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatal(w.Code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	get := func(ctx context.Context, method, path, token string) chan int {
		out := make(chan int, 1)
		go func() {
			r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader("{}"))
			r.Host = "join.example.org"
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			f.public.ServeHTTP(w, r)
			out <- w.Code
		}()
		return out
	}
	// The callbacks fill their places: 3 of 4 (one place is for SCIM and logout).
	for i := range 3 {
		get(ctx, http.MethodGet, fmt.Sprintf("/n/prod/oidc/callback?state=s%d&code=c", i), "")
	}
	time.Sleep(200 * time.Millisecond)
	if code := <-get(ctx, http.MethodGet, "/n/prod/oidc/callback?state=x&code=c", ""); code != http.StatusServiceUnavailable {
		t.Errorf("a callback above its quota: %d", code)
	}
	scim := get(ctx, http.MethodGet, "/n/prod/scim/v2/Users", "mgscim_good")
	var req *edgev1.RelayRequest
	for i := 0; i < 50 && req == nil; i++ {
		w := f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/poll", nil, f.node, "prod")
		resp := &edgev1.PollResponse{}
		_ = proto.Unmarshal(w.Body.Bytes(), resp)
		for _, r := range resp.GetRequests() {
			if r.GetKind() == "scim" {
				req = r
			}
		}
	}
	if req == nil {
		t.Fatal("the SCIM request did not get a place")
	}
	ans, _ := proto.Marshal(&edgev1.RelayAnswer{Status: 200, ContentType: "application/scim+json", Body: []byte(`{}`)})
	f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/answer/"+req.GetId(), ans, f.node, "prod")
	if code := <-scim; code != http.StatusOK {
		t.Errorf("the SCIM request: %d", code)
	}
	cancel()

	// No route access.
	if code := <-get(context.Background(), http.MethodPost, "/n/prod/access", ""); code != http.StatusNotFound {
		t.Errorf("the path access: %d", code)
	}

	// The rate limit before the relay API on the public listener.
	g := newFixtureWith(t, func(c *edge.Config) { c.Limits.Rate, c.Limits.Burst = 1, 3 })
	h := g.e.Handler()
	limited := false
	for range 10 {
		r := httptest.NewRequest(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/poll", nil)
		r.Host = "join.example.org"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		limited = limited || w.Code == http.StatusTooManyRequests
	}
	if !limited {
		t.Error("no rate limit before the relay API")
	}
}

// TestHSTS (S-15, L-3 of the second assessment of 2026-12-01): with TLS at the edge, the answers have
// Strict-Transport-Security; without TLS (the mode proxy: the proxy sets it), not.
func TestHSTS(t *testing.T) {
	f := newFixture(t)
	for _, tlsOn := range []bool{true, false} {
		r := httptest.NewRequest(http.MethodGet, "/j", nil)
		r.Host = "join.example.org"
		if tlsOn {
			r.TLS = &tls.ConnectionState{ServerName: "join.example.org"}
		} else {
			r.TLS = nil
		}
		w := httptest.NewRecorder()
		f.public.ServeHTTP(w, r)
		if got := w.Header().Get("Strict-Transport-Security"); (got != "") != tlsOn || tlsOn && !strings.HasPrefix(got, "max-age=") {
			t.Errorf("TLS %v: %q", tlsOn, got)
		}
	}
}

// TestCredentialNodesOnly (S-10, release 0.26, ADR-0058): when the manifest has the credential nodes, the edge
// accepts the bundle, the poll and the answer only of a credential node; a manifest without them accepts each node.
func TestCredentialNodesOnly(t *testing.T) {
	for _, roles := range []bool{false, true} {
		f := newFixture(t)
		other := f.secondNode()
		chain, err := manifest.New(f.manifests[0], f.net.Fingerprint)
		if err == nil {
			err = chain.Append(f.manifests[1])
		}
		if err != nil {
			t.Fatal(err)
		}
		m := proto.Clone(chain.Current()).(*signv1.Manifest)
		m.CredentialRoles = roles
		for _, n := range m.Nodes {
			n.Credential = roles && n.GetId() == f.net.NodeID
		}
		body, err := chain.Next(m)
		if err != nil {
			t.Fatal(err)
		}
		s, err := sign.Sign(sign.PurposeManifest, body, sign.NewEd25519Signer(f.net.VoteKey))
		if err != nil {
			t.Fatal(err)
		}
		f.manifests = append(f.manifests, s)
		if w := f.call(http.MethodPut, edge.RelayPrefix+"join.example.org/prod/bundle", f.bundle(1, nil), f.node, "prod"); w.Code != http.StatusNoContent {
			t.Fatalf("roles %v: the bundle of the credential node: %d %s", roles, w.Code, w.Body)
		}
		// The second node: an answer to an unknown request (404 when accepted; 403 when the node is refused).
		want := map[bool]int{false: http.StatusNotFound, true: http.StatusForbidden}[roles]
		ans, _ := proto.Marshal(&edgev1.RelayAnswer{Status: 200})
		if w := f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/answer/nope", ans, other, "prod"); w.Code != want {
			t.Errorf("roles %v: an answer of a node that is not a credential node: %d, want %d", roles, w.Code, want)
		}
		if roles {
			if w := f.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/poll", nil, other, "prod"); w.Code != http.StatusForbidden {
				t.Errorf("a poll of a node that is not a credential node: %d", w.Code)
			}
			b := f.bundle(2, func(b *edgev1.Bundle) { b.IssuerNodeId = "nod_other" })
			if w := f.call(http.MethodPut, edge.RelayPrefix+"join.example.org/prod/bundle", b, other, "prod"); w.Code != http.StatusForbidden {
				t.Errorf("a bundle of a node that is not a credential node: %d", w.Code)
			}
		}
	}
}

// TestRelayLimitOnlyFailures (S-29, SR-2026-12-02): on the public listener (relay_listen empty) the rate limit counts
// only the relay calls that fail the check of the signature; the signed calls of a node are not limited (before: a
// SCIM sync of 45 requests got HTTP 429 for the answers of the node, and the answers were lost).
func TestRelayLimitOnlyFailures(t *testing.T) {
	g := newFixtureWith(t, func(c *edge.Config) { c.Limits.Rate, c.Limits.Burst = 1, 3 })
	if w := g.call(http.MethodPut, edge.RelayPrefix+"join.example.org/prod/bundle", g.bundle(1, nil), g.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatal(w.Code)
	}
	h := g.e.Handler()
	ans, _ := proto.Marshal(&edgev1.RelayAnswer{Status: 200})
	for i := range 20 {
		path := edge.RelayPrefix + fmt.Sprintf("join.example.org/prod/answer/unknown%d", i)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(ans))
		r.Host = "join.example.org"
		sig, err := sign.SignRequest(g.node, http.MethodPost, path, edge.RelayNode("join.example.org", "prod"), "", ans, time.Now(), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set(sign.RequestHeaderName, sig)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests {
			t.Fatalf("the signed answer %d of the node: HTTP 429", i)
		}
	}
}

// TestQueueLogoutQuota (S-30, SR-2026-12-02): back-channel logouts (no authentication at the edge) share the open
// places with the callbacks; they can not take the places of SCIM.
func TestQueueLogoutQuota(t *testing.T) {
	f := newFixtureWith(t, func(c *edge.Config) { c.Limits.Waiting, c.Limits.Rate, c.Limits.Burst = 4, 1000, 1000 })
	sum := sha256.Sum256([]byte("mgscim_good"))
	if w := f.call(http.MethodPut, edge.RelayPrefix+"join.example.org/prod/bundle", f.bundle(1, func(b *edgev1.Bundle) {
		b.ScimTokenHashes = [][]byte{sum[:]}
	}), f.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatal(w.Code)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	get := func(method, path, token string) chan int {
		out := make(chan int, 1)
		go func() {
			r := httptest.NewRequestWithContext(ctx, method, path, strings.NewReader("logout_token=junk"))
			r.Host = "join.example.org"
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			f.public.ServeHTTP(w, r)
			out <- w.Code
		}()
		return out
	}
	var logouts []chan int
	for range 4 {
		logouts = append(logouts, get(http.MethodPost, "/n/prod/oidc/backchannel-logout", ""))
	}
	time.Sleep(200 * time.Millisecond)
	refused := 0
	for _, c := range logouts {
		select {
		case code := <-c:
			if code == http.StatusServiceUnavailable {
				refused++
			}
		default:
		}
	}
	if refused == 0 {
		t.Error("four logouts took all four places of the queue")
	}
	scim := get(http.MethodGet, "/n/prod/scim/v2/Users", "mgscim_good")
	time.Sleep(200 * time.Millisecond)
	select {
	case code := <-scim:
		t.Errorf("the SCIM request did not wait for the node: %d", code)
	default:
	}
}
