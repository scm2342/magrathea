package agent

import (
	"context"
	"os"
	"strings"
	"testing"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/nebulactl"
)

func tunnelCert(name string) *nebulactl.TunnelCert {
	c := &nebulactl.TunnelCert{}
	c.Details.Name = name
	return c
}

// TestCloseTunnels (release 0.28, plan 36 §6): one tunnel by its name, its short name or an overlay address; all
// tunnels but the ones to the server nodes; a clear error for a peer without a tunnel.
func TestCloseTunnels(t *testing.T) {
	neb := &fakeTunnels{tunnels: []nebulactl.Tunnel{
		{VpnAddrs: []string{"10.87.0.1"}, LocalIndex: 1, Cert: tunnelCert("nod_1")},
		{VpnAddrs: []string{"10.87.0.16"}, LocalIndex: 2, Cert: tunnelCert("laptop.alice")},
		{VpnAddrs: []string{"10.87.0.18"}, LocalIndex: 3, Cert: tunnelCert("nas.servers")},
	}}
	a := &Agent{nebula: neb, log: quiet}
	nodes, addrs := map[string]string{"nod_1": "n1"}, map[string]bool{"10.87.0.1": true}
	for _, peer := range []string{"laptop", "laptop.alice", "10.87.0.16"} {
		neb.closed = nil
		if closed, err := a.closeTunnels(peer, false, nodes, addrs); err != nil || strings.Join(closed, " ") != "laptop.alice" ||
			strings.Join(neb.closed, " ") != "10.87.0.16" {
			t.Errorf("close %s: %v %v %v", peer, closed, neb.closed, err)
		}
	}
	neb.closed = nil
	if _, err := a.closeTunnels("phone", false, nodes, addrs); err == nil || !strings.Contains(err.Error(), `no tunnel to "phone"`) {
		t.Errorf("a peer without a tunnel: %v", err)
	}
	if closed, err := a.closeTunnels("", true, nodes, addrs); err != nil || strings.Join(neb.closed, " ") != "10.87.0.16 10.87.0.18" ||
		len(closed) != 2 {
		t.Errorf("all: %v %v %v", closed, neb.closed, err)
	}
	// One server node by its name (it is not "all").
	neb.closed = nil
	if _, err := a.closeTunnels("n1", false, nodes, addrs); err != nil || strings.Join(neb.closed, " ") != "10.87.0.1" {
		t.Errorf("close n1: %v %v", neb.closed, err)
	}
}

// TestCloseTunnelRight: the agent socket needs the right of the local settings; a peer or all.
func TestCloseTunnelRight(t *testing.T) {
	a := New(Options{Dir: t.TempDir(), SettingsGroup: "magrathea-settings-none"})
	l := &localService{a}
	uid := os.Getuid()
	a.own = unixUser(uint32(uid + 1))
	ctx := withPeer(context.Background(), "someone", unixUser(uint32(uid)))
	if _, err := l.CloseTunnel(ctx, connect.NewRequest(&localv1.CloseTunnelRequest{Peer: "laptop"})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("a user without the right of the settings: %v", err)
	}
	root := withPeer(context.Background(), "root", unixUser(0))
	if _, err := l.CloseTunnel(root, connect.NewRequest(&localv1.CloseTunnelRequest{Peer: "laptop", All: true})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("a peer and all: %v", err)
	}
	a.nebula = &fakeTunnels{}
	if _, err := l.CloseTunnel(root, connect.NewRequest(&localv1.CloseTunnelRequest{Peer: "laptop"})); connect.CodeOf(err) != connect.CodeFailedPrecondition ||
		!strings.Contains(err.Error(), "no tunnel") {
		t.Errorf("root, a peer without a tunnel: %v", err)
	}
}
