package admin

import (
	"context"
	"strings"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

// PathText is the path of a tunnel for the frontends (release 0.25, plan 34): "direct", "via n1" (the relays), or
// "no path yet"; an agent before release 0.25 gives no path: "".
func PathText(t *localv1.LocalTunnel) string {
	switch t.GetPath() {
	case "direct":
		return "direct"
	case "relay":
		return "via " + strings.Join(t.GetRelays(), ", ")
	case "none":
		return "no path yet"
	}
	return ""
}

// PathCounts counts the tunnels by path: direct, through a relay, and without a path yet.
func PathCounts(ts []*localv1.LocalTunnel) (direct, relay, none int) {
	for _, t := range ts {
		switch t.GetPath() {
		case "direct":
			direct++
		case "relay":
			relay++
		case "none":
			none++
		}
	}
	return
}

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
