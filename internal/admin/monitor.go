package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/gen/magrathea/api/v1/apiv1connect"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/agent"
)

// MaxStreamRecords is the most records of one node that a read of the recent logs or spans (without follow) takes
// (S-288, SR-2026-12-13): a node keeps 5000 lines, so a compromised node can not fill the memory of a frontend.
var MaxStreamRecords = 20000

// maxMonitorMessage is the largest message of the monitoring API that the client reads (S-288).
const maxMonitorMessage = 1 << 20

// ErrTooManyRecords: a node sent more than MaxStreamRecords records; the client stopped the stream.
var ErrTooManyRecords = errors.New("the node sent too many records; the stream stopped")

// monitorOn calls the MonitorService of the server node id only (plans/12).
func (c *Client) monitorOn(ctx context.Context, id string, fn func(apiv1connect.MonitorServiceClient) error) error {
	return c.call(agent.WithNode(ctx, id), func(h *http.Client, base string) error {
		return fn(apiv1connect.NewMonitorServiceClient(h, base, serverOpts, connect.WithReadMaxBytes(maxMonitorMessage)))
	})
}

// tooMany is ErrTooManyRecords with the limit.
func tooMany() error { return fmt.Errorf("%w (more than %d)", ErrTooManyRecords, MaxStreamRecords) }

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
		over := false
		err := c.monitorOn(ctx, id, func(s apiv1connect.MonitorServiceClient) error {
			stream, err := s.StreamLogs(ctx, connect.NewRequest(req))
			if err != nil {
				return err
			}
			defer stream.Close()
			n := 0
			for stream.Receive() {
				if n++; n > MaxStreamRecords && !req.GetFollow() {
					over = true // not an error of the call: else the client tries another address of the node
					return nil
				}
				e := stream.Msg().GetEntry()
				req.SinceSeq = e.GetSeq()
				fn(e)
			}
			return stream.Err()
		})
		if over {
			return tooMany()
		}
		if err != nil || !req.GetFollow() || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

// NodeSpans streams the recent spans of the server node id to fn (as NodeLogs).
func (c *Client) NodeSpans(ctx context.Context, id string, req *apiv1.StreamSpansRequest, fn func(*apiv1.SpanEntry)) error {
	for {
		over := false
		err := c.monitorOn(ctx, id, func(s apiv1connect.MonitorServiceClient) error {
			stream, err := s.StreamSpans(ctx, connect.NewRequest(req))
			if err != nil {
				return err
			}
			defer stream.Close()
			n := 0
			for stream.Receive() {
				if n++; n > MaxStreamRecords && !req.GetFollow() {
					over = true // not an error of the call: else the client tries another address of the node
					return nil
				}
				e := stream.Msg().GetSpan()
				req.SinceSeq = e.GetSeq()
				fn(e)
			}
			return stream.Err()
		})
		if over {
			return tooMany()
		}
		if err != nil || !req.GetFollow() || ctx.Err() != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

// SetTelemetryExport sets the OTLP endpoint of the server nodes (plans/12): an https:// URL, or "" for none.
func (c *Client) SetTelemetryExport(ctx context.Context, endpoint string) (uint64, error) {
	return c.Submit(ctx, Op(&raftv1.SetTelemetryExport{OtlpEndpoint: endpoint}))
}
