package servernode

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/apiclient"
	"github.com/scm2342/magrathea/internal/joindesc"
	"github.com/scm2342/magrathea/internal/manifest"
	"github.com/scm2342/magrathea/internal/nebularun"
	"github.com/scm2342/magrathea/internal/server"
)

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestInitAndRun(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	res, err := Init(ctx, InitOptions{Dir: dir, Logger: log,
		Network: server.NetworkParams{Name: "home", NodeName: "n1", OwnerLogin: "alice", Endpoints: []string{"192.0.2.1:4242"},
			Cidr4: netip.MustParsePrefix("10.87.0.0/16")},
		NodeConfig: NodeConfig{Listen: addr, APIEndpoints: []string{"https://" + addr}, NebulaSocket: filepath.Join(dir, "neb.sock")}})
	if err != nil {
		t.Fatal(err)
	}
	for file, mode := range map[string]os.FileMode{"keys/node.key": 0o600, "keys/ca.key": 0o600, "keys/nebula.key": 0o640,
		"keys/ca.crt": 0o640, "node.json": 0o640, "owner.mgjoin": 0o600} {
		fi, err := os.Stat(filepath.Join(dir, file))
		if err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v %v, want %v", file, fi.Mode(), err, mode)
		}
	}
	yml, err := os.ReadFile(filepath.Join(dir, "nebula", "current", "nebula.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"am_lighthouse: true", "port: 4242", filepath.Join(dir, "nebula", "current", "host.crt"),
		"group: mg:bootstrap", "disconnect_invalid: true"} {
		if !strings.Contains(string(yml), want) {
			t.Errorf("node nebula.yml without %q:\n%s", want, yml)
		}
	}
	// The generation is a valid Nebula configuration (the embedded Nebula checks it).
	if code := nebularun.Main([]string{"-config", filepath.Join(dir, "nebula", "current", "nebula.yml"), "-test"}, "test"); code != 0 {
		t.Errorf("magrathea nebula -test: exit code %d", code)
	}
	if _, err := Init(ctx, InitOptions{Dir: dir, Logger: log}); err == nil {
		t.Error("second init in the same directory accepted")
	}

	rctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- Run(rctx, dir, log) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run: %v", err)
		}
	}()

	// A client verifies the owner invitation against the running node, as the agent does before the enrollment.
	sd, err := joindesc.Parse(res.JoinText)
	if err != nil {
		t.Fatal(err)
	}
	d, err := joindesc.Peek(sd)
	if err != nil {
		t.Fatal(err)
	}
	client := apiv1connect.NewEnrollServiceClient(apiclient.New(d.GetPins(), nil, ""), d.GetEndpoints()[0])
	var ms *connect.Response[apiv1.GetNetworkManifestsResponse]
	for i := 0; ; i++ {
		if ms, err = client.GetNetworkManifests(ctx, connect.NewRequest(&apiv1.GetNetworkManifestsRequest{})); err == nil || i > 50 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	chain, err := manifest.New(ms.Msg.GetManifests()[0], d.GetNetworkFingerprint())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := joindesc.Verify(sd, chain, time.Now()); err != nil {
		t.Errorf("owner invitation: %v", err)
	}
}
