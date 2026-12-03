package admin

import (
	"context"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
)

// Paths returns the live paths between the hosts and the setting of the reports (release 0.25, plan 34).
func (c *Client) Paths(ctx context.Context) (*apiv1.ListPathsResponse, error) {
	var out *apiv1.ListPathsResponse
	err := c.Admin(ctx, func(s apiv1connect.AdminServiceClient) error {
		resp, err := s.ListPaths(ctx, connect.NewRequest(&apiv1.ListPathsRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// LivePathText is a live path for the frontends: "laptop -> nas: via n1 (report of the device, not verified; 3m ago,
// stale)".
func LivePathText(p *apiv1.LivePath, now time.Time) string {
	path := p.GetKind()
	if p.GetKind() == "relay" {
		path = "via " + p.GetRelay()
	}
	src := "server node " + p.GetReporter()
	if p.GetSource() == "device" {
		src = "report of the device, not verified"
	}
	age := now.Sub(time.UnixMilli(p.GetSeenMs())).Round(time.Second)
	out := p.GetFrom() + " -> " + p.GetTo() + ": " + path + " (" + src + "; " + age.String() + " ago"
	if p.GetStale() {
		out += ", stale"
	}
	if p.GetShouldBeDirect() { // release 0.28 (plan 36)
		out += ", should be direct: the hosts are in one network"
	}
	return out + ")"
}
