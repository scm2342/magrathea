package edge_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	edgev1 "github.com/scm2342/magrathea/gen/magrathea/edge/v1"
	"github.com/scm2342/magrathea/internal/edge"
	"google.golang.org/protobuf/proto"
)

// replicas returns two replicas of one edge (A and B) that are peers of each other (ADR-0064).
func replicas(t *testing.T, keyB string) (a, b *fixture) {
	t.Helper()
	return replicasWith(t, keyB, nil, nil)
}

// replicasWith is replicas with a change of the configuration of A and of B (nil: none).
func replicasWith(t *testing.T, keyB string, changeA, changeB func(*edge.Config)) (a, b *fixture) {
	t.Helper()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "peer.key")
	if err := os.WriteFile(keyFile, []byte(strings.Repeat("k", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFileB := keyFile
	if keyB != "" {
		keyFileB = filepath.Join(dir, "other.key")
		if err := os.WriteFile(keyFileB, []byte(keyB), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	la, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lb, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := func(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }
	a = newFixtureWith(t, func(c *edge.Config) {
		c.Peers = edge.PeerConfig{Addresses: lb.Addr().String(), Port: port(la), KeyFile: keyFile}
		if changeA != nil {
			changeA(c)
		}
	})
	cfgB, err := edge.ParseConfig([]byte(`
tls:
  mode: proxy
hosts:
  - name: join.example.org
networks:
  - host: join.example.org
    network: prod
    fingerprint: ` + hex.EncodeToString(a.net.Fingerprint) + `
    listed: true
`))
	if err != nil {
		t.Fatal(err)
	}
	cfgB.Limits.AnswerWait = 3 * time.Second
	cfgB.Peers = edge.PeerConfig{Addresses: la.Addr().String(), Port: port(lb), KeyFile: keyFileB}
	if changeB != nil {
		changeB(cfgB)
	}
	eb, err := edge.New(cfgB, nil)
	if err != nil {
		t.Fatal(err)
	}
	b = &fixture{t: t, e: eb, relay: eb.RelayHandler(), public: eb.PublicHandler(), net: a.net, node: a.node}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = a.e.ServePeers(ctx, la) }()
	go func() { _ = eb.ServePeers(ctx, lb) }()
	return a, b
}

// TestReplicas (ADR-0064): a bundle that a node publishes to replica A reaches replica B; a request of a client at A,
// while the node polls only B, goes to the node through B, and the answer back to the client at A.
func TestReplicas(t *testing.T) {
	a, b := replicas(t, "")
	put := edge.RelayPrefix + "join.example.org/prod/bundle"
	if w := a.call(http.MethodPut, put, a.bundle(1, nil), a.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatalf("publish at A: %d %s", w.Code, w.Body)
	}
	for i := 0; ; i++ {
		if w := b.get("/.well-known/magrathea"); w.Code == http.StatusOK && strings.Contains(w.Body.String(), "prod") {
			break
		}
		if i > 150 { // the share at once, else the resync of the peers (each 10 s)
			t.Fatal("the bundle did not reach B")
		}
		time.Sleep(100 * time.Millisecond)
	}
	// The node polls B only.
	polled := make(chan *edgev1.RelayRequest, 1)
	go func() {
		for i := 0; i < 20; i++ {
			w := b.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/poll", nil, b.node, "prod")
			resp := &edgev1.PollResponse{}
			if w.Code != http.StatusOK || proto.Unmarshal(w.Body.Bytes(), resp) != nil {
				return
			}
			if len(resp.GetRequests()) > 0 {
				polled <- resp.GetRequests()[0]
				return
			}
		}
	}()
	time.Sleep(200 * time.Millisecond) // the poll waits at B
	done := make(chan string, 1)
	go func() {
		w := a.get("/n/prod/oidc/callback?state=s&code=c")
		body, _ := io.ReadAll(w.Body)
		done <- strconv.Itoa(w.Code) + " " + string(body)
	}()
	var req *edgev1.RelayRequest
	select {
	case req = <-polled:
	case <-time.After(10 * time.Second):
		t.Fatal("the request of A did not reach the poll at B")
	}
	if req.GetQuery() != "state=s&code=c" {
		t.Fatalf("the request: %v", req)
	}
	ans, _ := proto.Marshal(&edgev1.RelayAnswer{Status: 200, ContentType: "text/html", Body: []byte("<p>ok</p>")})
	if w := b.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/answer/"+req.GetId(), ans, b.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatalf("the answer at B: %d %s", w.Code, w.Body)
	}
	select {
	case got := <-done:
		if got != "200 <p>ok</p>" {
			t.Errorf("the client at A got %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the client at A got no answer")
	}
}

// TestReplicasScimPlaces (S-53): the requests of a peer (leases) do not take the places of this replica; a flood of
// callbacks at replica A does not stop SCIM at replica B, which the node polls.
func TestReplicasScimPlaces(t *testing.T) {
	a, b := replicasWith(t, "",
		func(c *edge.Config) { c.Limits.Rate, c.Limits.Burst, c.Limits.Waiting = 1000, 1000, 8 },
		func(c *edge.Config) { c.Limits.Rate, c.Limits.Burst, c.Limits.Waiting = 1000, 1000, 4 })
	sum := sha256.Sum256([]byte("mgscim_good"))
	if w := a.call(http.MethodPut, edge.RelayPrefix+"join.example.org/prod/bundle", a.bundle(1, func(bd *edgev1.Bundle) {
		bd.ScimTokenHashes = [][]byte{sum[:]}
	}), a.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatal(w.Code)
	}
	for i := 0; ; i++ {
		if w := b.get("/.well-known/magrathea"); w.Code == http.StatusOK && strings.Contains(w.Body.String(), "prod") {
			break
		}
		if i > 150 {
			t.Fatal("the bundle did not reach B")
		}
		time.Sleep(100 * time.Millisecond)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The node polls B all the time.
	go func() {
		for ctx.Err() == nil {
			b.call(http.MethodPost, edge.RelayPrefix+"join.example.org/prod/poll", nil, b.node, "prod")
		}
	}()
	time.Sleep(200 * time.Millisecond)
	send := func(f *fixture, path, token string) chan int {
		out := make(chan int, 1)
		go func() {
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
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
	for i := range 6 { // the open places of A (8 places, a quarter for SCIM)
		send(a, fmt.Sprintf("/n/prod/oidc/callback?state=s%d&code=c", i), "")
	}
	time.Sleep(time.Second) // the notices; B takes leases
	scim := send(b, "/n/prod/scim/v2/Users", "mgscim_good")
	select {
	case code := <-scim:
		t.Fatalf("the SCIM request at B: %d (no place)", code)
	case <-time.After(500 * time.Millisecond): // it waits for the node: it has a place
	}
}

// TestPeerKey (ADR-0064): a replica with another peer key does not get the bundle (the pin of the TLS key and the
// peer key do not match), and a call without the key is refused.
func TestPeerKey(t *testing.T) {
	a, b := replicas(t, strings.Repeat("x", 32))
	put := edge.RelayPrefix + "join.example.org/prod/bundle"
	if w := a.call(http.MethodPut, put, a.bundle(1, nil), a.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatalf("publish at A: %d", w.Code)
	}
	time.Sleep(time.Second)
	if w := b.get("/.well-known/magrathea"); strings.Contains(w.Body.String(), "\"prod\"") {
		t.Error("a replica with another peer key got the bundle")
	}
	// A call to the peer handler without the key.
	w := &recorder{h: http.Header{}}
	r, _ := http.NewRequest(http.MethodPost, "/peer/v1/notice", strings.NewReader("{}"))
	a.e.PeerHandler().ServeHTTP(w, r)
	if w.code != http.StatusForbidden {
		t.Errorf("a call without the peer key: %d", w.code)
	}
}

type recorder struct {
	h    http.Header
	code int
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(c int)           { r.code = c }

// TestReadyz (release 0.33, a fix of ADR-0064; the VM test edge-k3s): a replica with peers is not ready before it has
// a bundle (a load balancer must not send it requests that it can only refuse with 503); then it is ready. A single
// edge without peers is ready at once. Any Host.
func TestReadyz(t *testing.T) {
	a, b := replicas(t, "")
	if w := b.get("/readyz"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("B before a bundle: %d", w.Code)
	}
	put := edge.RelayPrefix + "join.example.org/prod/bundle"
	if w := a.call(http.MethodPut, put, a.bundle(1, nil), a.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatalf("publish at A: %d %s", w.Code, w.Body)
	}
	if w := a.get("/readyz"); w.Code != http.StatusServiceUnavailable { // A has the networks prod and dev (S-85)
		t.Errorf("A with the bundle of prod only: %d", w.Code)
	}
	for i := 0; ; i++ {
		if w := b.get("/readyz"); w.Code == http.StatusOK {
			break
		}
		if i > 150 {
			t.Fatal("B is not ready after the bundle reached it")
		}
		time.Sleep(100 * time.Millisecond)
	}
	single := newFixtureWith(t, nil)
	r := httptest.NewRequest(http.MethodGet, "http://10.0.0.7:8080/readyz", nil)
	w := httptest.NewRecorder()
	single.public.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("a single edge: %d", w.Code)
	}
}

// TestReadyzAllNetworks (S-85, SR-2026-12-03): with peers, a replica is ready only when each attached network has a
// bundle, not after the first one.
func TestReadyzAllNetworks(t *testing.T) {
	a, b := replicasWith(t, "", nil, func(c *edge.Config) {
		c.Networks = append(c.Networks, edge.Attachment{Host: "join.example.org", Network: "other",
			Fingerprint: strings.Repeat("ab", 32)})
	})
	put := edge.RelayPrefix + "join.example.org/prod/bundle"
	if w := a.call(http.MethodPut, put, a.bundle(1, nil), a.node, "prod"); w.Code != http.StatusNoContent {
		t.Fatalf("publish at A: %d %s", w.Code, w.Body)
	}
	for i := 0; ; i++ { // the bundle of prod reaches B
		if w := b.get("/.well-known/magrathea"); w.Code == http.StatusOK && strings.Contains(w.Body.String(), "prod") {
			break
		}
		if i > 150 {
			t.Fatal("the bundle did not reach B")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if w := b.get("/readyz"); w.Code != http.StatusServiceUnavailable {
		t.Errorf("B with the bundle of one network of two: %d", w.Code)
	}
}
