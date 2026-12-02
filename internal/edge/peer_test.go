package edge_test

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"net/http"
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
	})
	cfgB, err := edge.ParseConfig([]byte(`
tls:
  mode: proxy
hosts:
  - name: join.acme.org
networks:
  - host: join.acme.org
    network: prod
    fingerprint: ` + hex.EncodeToString(a.net.Fingerprint) + `
    listed: true
`))
	if err != nil {
		t.Fatal(err)
	}
	cfgB.Limits.AnswerWait = 3 * time.Second
	cfgB.Peers = edge.PeerConfig{Addresses: la.Addr().String(), Port: port(lb), KeyFile: keyFileB}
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
	put := edge.RelayPrefix + "join.acme.org/prod/bundle"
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
			w := b.call(http.MethodPost, edge.RelayPrefix+"join.acme.org/prod/poll", nil, b.node, "prod")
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
	if w := b.call(http.MethodPost, edge.RelayPrefix+"join.acme.org/prod/answer/"+req.GetId(), ans, b.node, "prod"); w.Code != http.StatusNoContent {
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

// TestPeerKey (ADR-0064): a replica with another peer key does not get the bundle (the pin of the TLS key and the
// peer key do not match), and a call without the key is refused.
func TestPeerKey(t *testing.T) {
	a, b := replicas(t, strings.Repeat("x", 32))
	put := edge.RelayPrefix + "join.acme.org/prod/bundle"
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
