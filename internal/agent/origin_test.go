package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/tlspin"
	"google.golang.org/protobuf/proto"
)

type originX struct {
	apiv1connect.UnimplementedAgentServiceHandler
	bundle *apiv1.ConfigBundle
	latest uint64
}

func (x *originX) WatchConfig(context.Context, *connect.Request[apiv1.WatchConfigRequest]) (*connect.Response[apiv1.WatchConfigResponse], error) {
	return connect.NewResponse(&apiv1.WatchConfigResponse{Config: x.bundle, LatestManifestVersion: x.latest}), nil
}

func (x *originX) GetManifests(context.Context, *connect.Request[apiv1.GetManifestsRequest]) (*connect.Response[apiv1.GetManifestsResponse], error) {
	return nil, connect.NewError(connect.CodeUnavailable, errors.New("try another node"))
}

// TestAgreementOriginOfBundle (S-47, ADR-0043): the compromised node X answers WatchConfig with its bundle and a newer
// manifest version and refuses GetManifests; the agent then calls another node. The origin of the bundle stays X:
// the agent does not ask X for the agreement with its own bundle.
func TestAgreementOriginOfBundle(t *testing.T) {
	n := startNode(t)
	dir := t.TempDir()
	ctx := context.Background()
	if _, err := newAgent(dir, nil).Join(ctx, n.joinText, "laptop", "linux", func(Confirmation) bool { return true }); err != nil {
		t.Fatal(err)
	}
	a := New(Options{Dir: dir, NebulaSocket: filepath.Join(dir, "neb.sock"), Log: quiet, DeadMan: 300 * time.Millisecond})
	if err := a.Load(); err != nil {
		t.Fatal(err)
	}
	a.probe = func(context.Context, *client) error { return nil }
	v := a.state.NodeID

	b := proto.Clone(a.currentBundle()).(*apiv1.ConfigBundle)
	cfg, err := nebulacfg.Parse(b.GetNebulaConfig())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Firewall.Inbound = append(cfg.Firewall.Inbound, cfg.Firewall.Outbound...)
	if b.NebulaConfig, err = cfg.Marshal(); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b.NebulaConfig)
	b.ConfigHash, b.ConfigVersion = h[:], b.ConfigVersion+1

	// The compromised node X (a node of the manifest in the scenario): its own TLS identity.
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	crt, pin, err := tlspin.Certificate(key, "x", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	x := &originX{bundle: b, latest: a.state.ManifestVersion + 1}
	_, hx := apiv1connect.NewAgentServiceHandler(x)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{crt}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: hx}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { srv.Close() })
	xt := target{base: "https://" + l.Addr().(*net.TCPAddr).String(), node: "nod_x", pins: [][]byte{pin}}
	// X is first: it is the node of the last call (the long-poll).
	a.testTargets = func(ts []target) []target { return append([]target{xt}, ts...) }
	a.manifestAt = a.opt.Now()
	a.lastReport.Store(a.opt.Now().UnixMilli())
	var gotFrom string
	a.peers = func(from string) []string {
		gotFrom = from
		var out []string
		for _, id := range []string{"nod_x", v} {
			if id != from {
				out = append(out, id)
			}
		}
		return out
	}
	old := a.currentBundle()
	var asked []string
	a.peerBundle = func(_ context.Context, _ *client, node string) (*apiv1.ConfigBundle, error) {
		asked = append(asked, node)
		if node == "nod_x" {
			return b, nil // X confirms its own bundle
		}
		return old, nil
	}
	start, _ := a.gens.Current()
	c := a.newClient()
	err = a.configStep(ctx, c, 3*time.Second)
	t.Logf("configStep: %v; from=%q (V=%q); asked=%v", err, gotFrom, v, asked)
	if g, _ := a.gens.Current(); g != start {
		t.Fatalf("the bundle of X was applied with the agreement of X only (from=%q, asked=%v)", gotFrom, asked)
	}
}
