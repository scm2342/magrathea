package admin

// The WireGuard bridges (plan 58): the views for the frontends.

import (
	"context"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
)

// WireGuard returns the ranges, the gate, the bridges, the offers and the peers (a user without a read role: the own
// peers and the offered bridges).
func (c *Client) WireGuard(ctx context.Context) (*apiv1.ListWireGuardResponse, error) {
	var out *apiv1.ListWireGuardResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListWireGuard(ctx, connect.NewRequest(&apiv1.ListWireGuardRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// WireGuardPeerConfig returns the values of the configuration file of a peer (its owner or a reader).
func (c *Client) WireGuardPeerConfig(ctx context.Context, peerID string) (*apiv1.GetWireGuardPeerConfigResponse, error) {
	var out *apiv1.GetWireGuardPeerConfigResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.GetWireGuardPeerConfig(ctx, connect.NewRequest(&apiv1.GetWireGuardPeerConfigRequest{PeerId: peerID}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}
