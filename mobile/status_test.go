package mobile

import (
	"encoding/json"
	"testing"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/agent"
	"github.com/scm2342/magrathea/internal/nebulactl"
)

// TestStatusJSONPaths: the JSON of the status has the fields that the app reads for the peers and their paths (the
// Network tab): the name, the overlay and underlay addresses, the path and the names of the relays.
func TestStatusJSONPaths(t *testing.T) {
	node := nebulactl.Tunnel{VpnAddrs: []string{"10.87.0.1"}, CurrentRemote: "192.0.2.1:4242", Cert: &nebulactl.TunnelCert{}}
	node.Cert.Details.Name = "nod_1"
	nas := nebulactl.Tunnel{VpnAddrs: []string{"10.87.0.17"}, RelaysToMe: []string{"10.87.0.1"}, Cert: &nebulactl.TunnelCert{}}
	nas.Cert.Details.Name = "nas"
	waits := nebulactl.Tunnel{VpnAddrs: []string{"10.87.0.30"}}
	st := &localv1.GetStatusResponse{NebulaRunning: true,
		Tunnels: agent.LocalTunnels([]nebulactl.Tunnel{node, nas, waits}, map[string]string{"nod_1": "n1"}),
		Exit:    &localv1.LocalExit{Mode: "optional", ExitNodes: []string{"n2"}, Active: "n2"}}
	s, err := statusJSON(st)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(s)
	var got struct {
		NebulaRunning bool `json:"nebulaRunning"`
		Tunnels       []struct {
			Name             string   `json:"name"`
			OverlayAddresses []string `json:"overlayAddresses"`
			UnderlayAddress  string   `json:"underlayAddress"`
			Path             string   `json:"path"`
			Relays           []string `json:"relays"`
		} `json:"tunnels"`
		Exit struct {
			Active string `json:"active"`
		} `json:"exit"`
	}
	if err := json.Unmarshal([]byte(s), &got); err != nil {
		t.Fatal(err)
	}
	if !got.NebulaRunning || len(got.Tunnels) != 3 || got.Exit.Active != "n2" {
		t.Fatalf("status: %s", s)
	}
	n1, via, none := got.Tunnels[0], got.Tunnels[1], got.Tunnels[2]
	if n1.Name != "n1" || n1.Path != "direct" || n1.UnderlayAddress != "192.0.2.1:4242" || n1.OverlayAddresses[0] != "10.87.0.1" {
		t.Errorf("the direct tunnel: %+v", n1)
	}
	if via.Name != "nas" || via.Path != "relay" || len(via.Relays) != 1 || via.Relays[0] != "n1" || via.UnderlayAddress != "" {
		t.Errorf("the tunnel through the relay: %+v", via)
	}
	if none.Path != "none" {
		t.Errorf("the tunnel without a path: %+v", none)
	}
}
