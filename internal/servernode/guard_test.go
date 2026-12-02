package servernode

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/server"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// guardChain is a network with an offline root and three voters n1, n2, n3: version 1, and the chain after a
// recovery on n1 (version 2: n1 the only voter, ADR-0027).
func guardChain(t *testing.T) (fp []byte, v1 []*signv1.Signed, recovered []*signv1.Signed, root sign.Signer) {
	t.Helper()
	root, _, err := sign.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	m := &signv1.Manifest{NetworkId: "net_1", RootPubkey: root.Public().Key}
	for _, id := range []string{"n1", "n2", "n3"} {
		s, _, err := sign.GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		m.Nodes = append(m.Nodes, &signv1.ManifestNode{Id: id, Role: signv1.ManifestNode_ROLE_VOTER,
			ApiPubkey: s.Public().Key, CaCertificate: []byte(id + "\n")})
	}
	body, err := manifest.First(m)
	if err != nil {
		t.Fatal(err)
	}
	first, err := sign.Sign(sign.PurposeManifest, body, root)
	if err != nil {
		t.Fatal(err)
	}
	fp = manifest.Fingerprint(first)
	chain, err := manifest.New(first, fp)
	if err != nil {
		t.Fatal(err)
	}
	next := proto.Clone(chain.Current()).(*signv1.Manifest)
	fsm.RecoveryManifest(next, "n1")
	nb, err := chain.Next(next)
	if err != nil {
		t.Fatal(err)
	}
	second, err := sign.Sign(sign.PurposeManifest, nb, root)
	if err != nil {
		t.Fatal(err)
	}
	return fp, []*signv1.Signed{first}, []*signv1.Signed{first, second}, root
}

// extend returns the chain with one more manifest: the current one changed by f, signed by the root.
func extend(t *testing.T, fp []byte, ms []*signv1.Signed, root sign.Signer, f func(*signv1.Manifest)) []*signv1.Signed {
	t.Helper()
	chain, err := manifest.New(ms[0], fp)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms[1:] {
		if err := chain.Append(m); err != nil {
			t.Fatal(err)
		}
	}
	next := proto.Clone(chain.Current()).(*signv1.Manifest)
	f(next)
	body, err := chain.Next(next)
	if err != nil {
		t.Fatal(err)
	}
	s, err := sign.Sign(sign.PurposeManifest, body, root)
	if err != nil {
		t.Fatal(err)
	}
	return append(append([]*signv1.Signed{}, ms...), s)
}

func manifestBody(t *testing.T, s *signv1.Signed) *signv1.Manifest {
	t.Helper()
	m := &signv1.Manifest{}
	if err := proto.Unmarshal(s.GetBody(), m); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestStaleVoter (ADR-0063): an old voter (n2, with version 1) sees the recovered chain of n1 and is stale; the
// recovered node n1, an equal or an older chain, a chain with a wrong signature, and no answer are not.
func TestStaleVoter(t *testing.T) {
	fp, old, recovered, root := guardChain(t)
	ctx := context.Background()
	peers := []guardPeer{{"n1", []string{"a1"}, nil}, {"n2", []string{"a2"}, nil}, {"n3", []string{"a3"}, nil}}
	answers := func(byAddr map[string][]*signv1.Signed) fetchChain {
		return func(ctx context.Context, addr string, _ []byte) ([]*signv1.Signed, error) {
			if ms, ok := byAddr[addr]; ok {
				return ms, nil
			}
			return nil, errors.New("no answer")
		}
	}
	v1 := manifestBody(t, old[0])
	v2 := manifestBody(t, recovered[1])
	// n2 with version 1; n1 gives the recovered chain: stale.
	if r := staleVoter(ctx, "n2", v1, fp, peers, answers(map[string][]*signv1.Signed{"a1": recovered, "a3": old})); !strings.Contains(r, "non-voter") {
		t.Errorf("an old voter: %q", r)
	}
	// No answer: the node starts (the power failure of all nodes, ADR-0063).
	if r := staleVoter(ctx, "n2", v1, fp, peers, answers(nil)); r != "" {
		t.Errorf("no answer: %q", r)
	}
	// Only old voters answer: equal chains.
	if r := staleVoter(ctx, "n2", v1, fp, peers, answers(map[string][]*signv1.Signed{"a3": old})); r != "" {
		t.Errorf("an equal chain: %q", r)
	}
	// The recovered node itself is the voter of version 2.
	if r := staleVoter(ctx, "n1", v2, fp, peers, answers(map[string][]*signv1.Signed{"a2": old, "a3": old})); r != "" {
		t.Errorf("the recovered node: %q", r)
	}
	// A non-voter is never stale (it does not vote).
	if r := staleVoter(ctx, "n2", v2, fp, peers, answers(map[string][]*signv1.Signed{"a1": recovered})); r != "" {
		t.Errorf("a non-voter: %q", r)
	}
	// A newer manifest that another key signed: not accepted.
	_, _, other, _ := guardChain(t)
	forged := []*signv1.Signed{recovered[0], other[1]}
	if r := staleVoter(ctx, "n2", v1, fp, peers, answers(map[string][]*signv1.Signed{"a1": forged})); r != "" {
		t.Errorf("a forged manifest: %q", r)
	}
	// A chain of another network (another fingerprint): not accepted.
	if r := staleVoter(ctx, "n2", v1, fp, peers, answers(map[string][]*signv1.Signed{"a1": other})); r != "" {
		t.Errorf("another network: %q", r)
	}
	// Removed from the newer manifest (version 2 without n2).
	removed := extend(t, fp, old, root, func(m *signv1.Manifest) {
		m.Nodes = slices.DeleteFunc(m.Nodes, func(n *signv1.ManifestNode) bool { return n.GetId() == "n2" })
	})
	if r := staleVoter(ctx, "n2", v1, fp, peers, answers(map[string][]*signv1.Signed{"a3": removed})); !strings.Contains(r, "removes it") {
		t.Errorf("a removed voter: %q", r)
	}
	// A newer manifest in which this node stays a voter (another change): not stale.
	same := extend(t, fp, old, root, func(m *signv1.Manifest) { m.Nodes[2].Role = signv1.ManifestNode_ROLE_NONVOTER })
	if r := staleVoter(ctx, "n2", v1, fp, peers, answers(map[string][]*signv1.Signed{"a1": same})); r != "" {
		t.Errorf("a newer manifest with this node as a voter: %q", r)
	}
}

// TestStaleMarker: the marker of an old voter stops the start without a question to the other nodes, and rejoin
// removes it.
func TestStaleMarker(t *testing.T) {
	dir := t.TempDir()
	if staleMarker(dir) != "" {
		t.Fatal("a marker without a file")
	}
	if err := markStale(dir, "the reason"); err != nil {
		t.Fatal(err)
	}
	if staleMarker(dir) != "the reason" {
		t.Errorf("the marker: %q", staleMarker(dir))
	}
}

// TestRecoverRemovesMarker (S-48): `server recover` removes the marker of an old voter: the recovered node is the
// new cluster and starts.
func TestRecoverRemovesMarker(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := Init(ctx, InitOptions{Dir: dir, Logger: log,
		Network: server.NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice", Endpoints: []string{"192.0.2.1:4242"},
			Cidr4: netip.MustParsePrefix("10.87.0.0/16")},
		NodeConfig: NodeConfig{Listen: addr, APIEndpoints: []string{"https://" + addr}, NebulaSocket: filepath.Join(dir, "neb.sock")}}); err != nil {
		t.Fatal(err)
	}
	if err := markStale(dir, "the reason"); err != nil {
		t.Fatal(err)
	}
	if err := Recover(ctx, dir, nil); err != nil {
		t.Fatal(err)
	}
	if r := staleMarker(dir); r != "" {
		t.Errorf("the marker after the recovery: %q", r)
	}
}

// TestFetchNetworkManifests (S-46): the guard accepts the answer of a node only with the pin of the node and up to
// guardMaxBytes.
func TestFetchNetworkManifests(t *testing.T) {
	_, _, recovered, _ := guardChain(t)
	start := func(answer []*signv1.Signed) (addr string, pin []byte) {
		t.Helper()
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert, pin, err := tlspin.Certificate(key, "n1", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mux.Handle(apiv1connect.NewEnrollServiceHandler(manifestsHandler{answer: answer}))
		srv := httptest.NewUnstartedServer(mux)
		srv.TLS = tlspin.ServerConfig(cert)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return strings.TrimPrefix(srv.URL, "https://"), pin
	}
	ctx := context.Background()
	addr, pin := start(recovered)
	if ms, err := fetchNetworkManifests(ctx, addr, pin); err != nil || len(ms) != len(recovered) {
		t.Fatalf("the right pin: %d %v", len(ms), err)
	}
	_, other := start(recovered)
	if _, err := fetchNetworkManifests(ctx, addr, other); err == nil {
		t.Error("another key: accepted")
	}
	if _, err := fetchNetworkManifests(ctx, addr, nil); err == nil {
		t.Error("no pin: accepted")
	}
	big := []*signv1.Signed{{Body: make([]byte, guardMaxBytes+1)}}
	addr, pin = start(big)
	if _, err := fetchNetworkManifests(ctx, addr, pin); err == nil {
		t.Error("an answer larger than the limit: accepted")
	}
}

type manifestsHandler struct {
	apiv1connect.UnimplementedEnrollServiceHandler
	answer []*signv1.Signed
}

func (h manifestsHandler) GetNetworkManifests(context.Context, *connect.Request[apiv1.GetNetworkManifestsRequest]) (
	*connect.Response[apiv1.GetNetworkManifestsResponse], error) {
	return connect.NewResponse(&apiv1.GetNetworkManifestsResponse{Manifests: h.answer}), nil
}
