package admin

import (
	"context"
	"net/http"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	"github.com/scm2342/magrathea/internal/agent"
)

// monitorOn calls the MonitorService of the server node id only (plans/12).
func (c *Client) monitorOn(ctx context.Context, id string, fn func(apiv1connect.MonitorServiceClient) error) error {
	return c.call(agent.WithNode(ctx, id), func(h *http.Client, base string) error {
		return fn(apiv1connect.NewMonitorServiceClient(h, base))
	})
}

// NodeMetrics returns the metrics of the server node id (Prometheus text format).
func (c *Client) NodeMetrics(ctx context.Context, id string) (*apiv1.GetMetricsResponse, error) {
	var out *apiv1.GetMetricsResponse
	err := c.monitorOn(ctx, id, func(s apiv1connect.MonitorServiceClient) error {
		resp, err := s.GetMetrics(ctx, connect.NewRequest(&apiv1.GetMetricsRequest{}))
		if err == nil {
			out = resp.Msg
		}
		return err
	})
	return out, err
}

// NodeLogs streams the logs of the server node id to fn. With follow, it ends when ctx ends; it continues after
// the time limit of the server.
func (c *Client) NodeLogs(ctx context.Context, id string, req *apiv1.StreamLogsRequest, fn func(*apiv1.LogEntry)) error {
	for {
		err := c.monitorOn(ctx, id, func(s apiv1connect.MonitorServiceClient) error {
			stream, err := s.StreamLogs(ctx, connect.NewRequest(req))
			if err != nil {
				return err
			}
			defer stream.Close()
			for stream.Receive() {
				e := stream.Msg().GetEntry()
				req.SinceSeq = e.GetSeq()
				fn(e)
			}
			return stream.Err()
		})
		if err != nil || !req.GetFollow() || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}
