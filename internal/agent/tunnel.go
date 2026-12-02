package agent

// Close a tunnel of this device so that the next packet builds it again (release 0.28, plan 36 §6): for example to
// leave a relay when a direct path is possible now. Nebula also tells the peer, so both sides drop the tunnel. A
// local function of the device through the agent socket (the right of the local settings), not a change of the
// network.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"connectrpc.com/connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/nebulactl"
)

// TunnelNames are the names of a tunnel that a user can give: the name of the certificate (laptop.alice), its first
// label (laptop), the name of a server node, and the overlay addresses.
func TunnelNames(t nebulactl.Tunnel, nodes map[string]string) []string {
	var out []string
	if n := t.Name(); n != "" {
		out = append(out, n, strings.SplitN(n, ".", 2)[0])
		if nodes[n] != "" {
			out = append(out, nodes[n])
		}
	}
	return append(out, t.VpnAddrs...)
}

// CloseTunnels closes the tunnel to peer, or with all the tunnels to all hosts but the server nodes (the API and the
// lighthouses stay). It returns the names of the closed tunnels.
func (a *Agent) CloseTunnels(peer string, all bool) ([]string, error) {
	nodes := map[string]string{} // the ID of a server node (its certificate name) -> its name
	a.mu.RLock()
	if a.chain != nil {
		for _, n := range a.chain.Current().GetNodes() {
			nodes[n.GetId()] = n.GetName()
		}
	}
	a.mu.RUnlock()
	nodeAddrs := map[string]bool{}
	for _, n := range a.currentBundle().GetServerNodes() {
		nodeAddrs[n.GetIp4()] = true
	}
	return a.closeTunnels(peer, all, nodes, nodeAddrs)
}

// closeTunnels closes the tunnels; nodes are the names of the server nodes by ID, nodeAddrs their overlay addresses.
func (a *Agent) closeTunnels(peer string, all bool, nodes map[string]string, nodeAddrs map[string]bool) ([]string, error) {
	tunnels, err := a.nebula.Hostmap()
	if err != nil {
		return nil, fmt.Errorf("the tunnels of Nebula: %w", err)
	}
	var closed []string
	for _, t := range tunnels {
		if len(t.VpnAddrs) == 0 {
			continue
		}
		names := TunnelNames(t, nodes)
		if all {
			if nodes[t.Name()] != "" || slices.ContainsFunc(t.VpnAddrs, func(x string) bool { return nodeAddrs[x] }) {
				continue
			}
		} else if !slices.Contains(names, peer) {
			continue
		}
		if err := a.nebula.CloseTunnel(t.VpnAddrs[0]); err != nil {
			return closed, fmt.Errorf("close the tunnel to %s: %w", names[0], err)
		}
		closed = append(closed, names[0])
	}
	if !all && len(closed) == 0 {
		return nil, fmt.Errorf("no tunnel to %q (magrathea status -peers shows the tunnels)", peer)
	}
	return closed, nil
}

func (l *localService) CloseTunnel(ctx context.Context, req *connect.Request[localv1.CloseTunnelRequest]) (*connect.Response[localv1.CloseTunnelResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.settingsCaller(ctx); err != nil {
		return nil, err
	}
	if req.Msg.GetAll() == (req.Msg.GetPeer() != "") {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("give a peer or all, not both"))
	}
	closed, err := l.a.CloseTunnels(req.Msg.GetPeer(), req.Msg.GetAll())
	if err != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	l.a.log.Info("tunnels closed through the agent socket", "caller", p, "peer", req.Msg.GetPeer(), "all",
		req.Msg.GetAll(), "closed", closed)
	return connect.NewResponse(&localv1.CloseTunnelResponse{Closed: closed}), nil
}
