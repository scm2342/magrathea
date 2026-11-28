package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/sign"
	"github.com/scm2342/magrathea/internal/signer"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

// manifestServer answers only GetNetworkManifests (a node after a restore: a new key at the old endpoint).
type manifestServer struct {
	apiv1connect.UnimplementedEnrollServiceHandler
	ms    []*signv1.Signed
	asked atomic.Int32
}

func (m *manifestServer) GetNetworkManifests(context.Context, *connect.Request[apiv1.GetNetworkManifestsRequest]) (*connect.Response[apiv1.GetNetworkManifestsResponse], error) {
	m.asked.Add(1)
	return connect.NewResponse(&apiv1.GetNetworkManifestsResponse{Manifests: m.ms}), nil
}

// TestRediscover (ADR-0046, the restore): when no node of the manifest answers with its pin, the agent asks the
// endpoints for the manifest chain without the pin and takes only a chain that the voters (or the root) sign; it
// then pins the new key.
func TestRediscover(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := newAgent(dir, nil)
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	n.stop() // the loss of the node
	keys, err := signer.NewLocal(signer.Plain(filepath.Join(n.dir, "keys")), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// The new node at the old address: a new TLS key; the manifest version 2 has its pin.
	_, newKey, _ := ed25519.GenerateKey(rand.Reader)
	pin, _ := tlspin.Pin(newKey.Public().(ed25519.PublicKey))
	next := proto.Clone(a.chain.Current()).(*signv1.Manifest)
	next.Nodes[0].TlsSpkiHash = pin
	body, err := a.chain.Next(next)
	if err != nil {
		t.Fatal(err)
	}
	stranger, _, _ := sign.GenerateEd25519()
	forged, _ := sign.Sign(sign.PurposeManifest, body, stranger)
	good, _ := sign.Sign(sign.PurposeManifest, body, keys.Vote(), keys.Node())
	call := func() {
		_ = a.newClient().agentCall(ctx, func(cx context.Context, ac apiv1connect.AgentServiceClient) error {
			_, err := ac.GetManifests(cx, connect.NewRequest(&apiv1.GetManifestsRequest{}))
			return err
		})
	}
	// No node answers at all (the node is down): this search does not count for the interval.
	call()
	srv := &manifestServer{ms: append(append([]*signv1.Signed{}, a.chain.Signed(0)...), forged)}
	mux := http.NewServeMux()
	mux.Handle(apiv1connect.NewEnrollServiceHandler(srv))
	ln, err := net.Listen("tcp", n.addr)
	if err != nil {
		t.Fatal(err)
	}
	id := &tlspin.Identity{Key: newKey, Name: "new"}
	cfg := id.ServerConfig()
	cfg.NextProtos = []string{"h2", "http/1.1"}
	hs := &http.Server{Handler: mux}
	go func() { _ = hs.Serve(tls.NewListener(ln, cfg)) }()
	defer hs.Close()

	c := a.newClient()
	// A forged manifest: refused, the version stays.
	_ = c.agentCall(ctx, func(cx context.Context, ac apiv1connect.AgentServiceClient) error {
		_, err := ac.GetManifests(cx, connect.NewRequest(&apiv1.GetManifestsRequest{}))
		return err
	})
	if v := a.chain.Current().GetVersion(); v != 1 {
		t.Fatalf("version %d after a forged manifest", v)
	}
	if srv.asked.Load() == 0 {
		t.Fatal("no search after a search without an answer")
	}
	// The manifest of the voters: taken, and the next call pins the new key.
	srv.ms[len(srv.ms)-1] = good
	a.rediscoveredAt.Store(0)
	_ = c.agentCall(ctx, func(cx context.Context, ac apiv1connect.AgentServiceClient) error {
		_, err := ac.GetManifests(cx, connect.NewRequest(&apiv1.GetManifestsRequest{}))
		return err
	})
	if v := a.chain.Current().GetVersion(); v != 2 || a.state.ManifestVersion != 2 {
		t.Fatalf("version %d (state %d) after the manifest of the voters", v, a.state.ManifestVersion)
	}
	if ts := a.targets(); len(ts) == 0 || string(ts[0].pins[0]) != string(pin) {
		t.Error("the targets do not pin the new key")
	}
}
