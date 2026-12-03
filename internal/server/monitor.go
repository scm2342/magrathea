package server

import (
	"context"
	"errors"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/fsm"
	"github.com/scm2342/magrathea/internal/telemetry"
	"github.com/scm2342/magrathea/internal/tracing"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// monitorRoles may read the telemetry (plans/12: the monitor permission): the roles that read the state, and the
// role monitor (only telemetry).
var monitorRoles = []string{"owner", "admin", "viewer", "monitor"}

var errMonitorOff = errors.New("this node has no telemetry for the monitoring API")

// followLimit: a StreamLogs with follow ends after this time; the client continues with since_seq.
var followLimit = 10 * time.Minute

type monitorService struct {
	s    *Server
	mu   sync.Mutex
	seen map[string]bool // sessions with an audit event (one for each session and node)
}

// begin checks the permission and records the first call of a session in the audit log (plans/12).
func (m *monitorService) begin(ctx context.Context, what string) error {
	user, err := m.s.caller(ctx, monitorRoles)
	if err != nil {
		return err
	}
	sess := sessionFrom(ctx)
	key := user + "/" + sess.GetSessionId()
	m.mu.Lock()
	first := !m.seen[key]
	if m.seen == nil {
		m.seen = map[string]bool{}
	}
	m.seen[key] = true
	m.mu.Unlock()
	if first {
		m.s.audit(ctx, user, "monitor.session", m.s.cfg.NodeID, map[string]any{"first_call": what,
			"device": deviceFrom(ctx).id})
	}
	return nil
}

func (s *Server) nodeName(ctx context.Context) string {
	var name string
	_ = s.cfg.State.QueryRowContext(ctx, `SELECT name FROM nodes WHERE id = ?`, s.cfg.NodeID).Scan(&name)
	return name
}

func (m *monitorService) GetMetrics(ctx context.Context, _ *connect.Request[apiv1.GetMetricsRequest]) (*connect.Response[apiv1.GetMetricsResponse], error) {
	if err := m.begin(ctx, "metrics"); err != nil {
		return nil, err
	}
	s := m.s
	if s.cfg.Gatherer == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errMonitorOff)
	}
	text, err := telemetry.Text(s.cfg.Gatherer)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetMetricsResponse{NodeId: s.cfg.NodeID, NodeName: s.nodeName(ctx), Text: []byte(text)}), nil
}

func (m *monitorService) StreamLogs(ctx context.Context, req *connect.Request[apiv1.StreamLogsRequest], out *connect.ServerStream[apiv1.StreamLogsResponse]) error {
	if err := m.begin(ctx, "logs"); err != nil {
		return err
	}
	s := m.s
	if s.cfg.Ring == nil {
		return connect.NewError(connect.CodeUnavailable, errMonitorOff)
	}
	level, err := telemetry.ParseLevel(req.Msg.GetMinLevel())
	if err != nil {
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	name := s.nodeName(ctx)
	seq := req.Msg.GetSinceSeq()
	end := time.After(followLimit)
	for {
		entries, wait := s.cfg.Ring.Since(seq, level, req.Msg.GetComponent())
		for _, e := range entries {
			if err := out.Send(&apiv1.StreamLogsResponse{Entry: &apiv1.LogEntry{Seq: e.Seq, TimeMs: e.Time.UnixMilli(),
				Level: e.Level.String(), Message: e.Message, Component: e.Component, Attrs: e.Attrs, NodeId: s.cfg.NodeID,
				NodeName: name}}); err != nil {
				return err
			}
			seq = e.Seq
		}
		if !req.Msg.GetFollow() {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-end:
			return nil
		case <-wait:
		}
	}
}

// SetTelemetry gives the monitoring API the metrics and the log ring buffer of the node (plans/12).
func (s *Server) SetTelemetry(g prometheus.Gatherer, ring *telemetry.Ring, spans *tracing.SpanRing, tp trace.TracerProvider) {
	s.cfg.Gatherer, s.cfg.Ring, s.cfg.Spans = g, ring, spans
	if tp != nil {
		s.tracer = tp.Tracer("magrathea/server")
		s.tp = tp
	}
}

// tracerOf returns the tracer of the node (a no-op tracer without telemetry).
func (s *Server) tracerOf() trace.Tracer {
	if s.tracer == nil {
		return noop.NewTracerProvider().Tracer("")
	}
	return s.tracer
}

// raftApply puts an entry into the Raft log, with a span (plans/12: Raft apply).
func (s *Server) raftApply(ctx context.Context, entry []byte) (fsm.Result, error) {
	ctx, span := s.tracerOf().Start(ctx, "raft.apply")
	defer span.End()
	entry, err := s.seal(entry)
	if err != nil {
		return fsm.Result{}, err
	}
	res, err := s.cfg.Raft.Apply(ctx, entry)
	switch {
	case err != nil:
		span.SetStatus(codes.Error, err.Error())
	case res.Rejected():
		span.SetAttributes(tracing.Attr("rejected", res.Reason))
	}
	return res, err
}

func (m *monitorService) StreamSpans(ctx context.Context, req *connect.Request[apiv1.StreamSpansRequest], out *connect.ServerStream[apiv1.StreamSpansResponse]) error {
	if err := m.begin(ctx, "traces"); err != nil {
		return err
	}
	s := m.s
	if s.cfg.Spans == nil {
		return connect.NewError(connect.CodeUnavailable, errMonitorOff)
	}
	name := s.nodeName(ctx)
	seq := req.Msg.GetSinceSeq()
	end := time.After(followLimit)
	for {
		spans, wait := s.cfg.Spans.Since(seq, req.Msg.GetOperation())
		for _, sp := range spans {
			if err := out.Send(&apiv1.StreamSpansResponse{Span: &apiv1.SpanEntry{Seq: sp.Seq, TraceId: sp.TraceID,
				SpanId: sp.SpanID, ParentId: sp.ParentID, Name: sp.Name, StartMs: sp.Start.UnixMilli(),
				DurationUs: sp.Duration.Microseconds(), Error: sp.Error, Attrs: sp.Attrs, NodeId: s.cfg.NodeID,
				NodeName: name}}); err != nil {
				return err
			}
			seq = sp.Seq
		}
		if !req.Msg.GetFollow() {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-end:
			return nil
		case <-wait:
		}
	}
}
