package telemetry

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

// SampleRatio: the part of the new traces that the node records (plans/12: sampled). A trace that the caller
// samples is always recorded.
const SampleRatio = 0.1

// Span is a finished span of the ring buffer (plans/12: `magrathea monitor traces`).
type Span struct {
	Seq      uint64
	TraceID  string
	SpanID   string
	ParentID string
	Name     string
	Start    time.Time
	Duration time.Duration
	Error    string // the status message of an error, else empty
	Attrs    map[string]string
}

// SpanRing keeps the recent finished spans of the process (bounded): an sdktrace.SpanProcessor.
type SpanRing struct {
	mu     sync.Mutex
	spans  []Span
	next   uint64
	notify chan struct{}
}

// NewSpanRing returns a ring of size spans.
func NewSpanRing(size int) *SpanRing {
	return &SpanRing{spans: make([]Span, 0, size), next: 1, notify: make(chan struct{})}
}

func (r *SpanRing) OnStart(context.Context, sdktrace.ReadWriteSpan) {}
func (r *SpanRing) Shutdown(context.Context) error                  { return nil }
func (r *SpanRing) ForceFlush(context.Context) error                { return nil }

// OnEnd stores the span.
func (r *SpanRing) OnEnd(s sdktrace.ReadOnlySpan) {
	sp := Span{TraceID: s.SpanContext().TraceID().String(), SpanID: s.SpanContext().SpanID().String(),
		Name: s.Name(), Start: s.StartTime(), Duration: s.EndTime().Sub(s.StartTime()), Attrs: map[string]string{}}
	if s.Parent().IsValid() {
		sp.ParentID = s.Parent().SpanID().String()
	}
	if st := s.Status(); st.Code.String() == "Error" {
		sp.Error = st.Description
		if sp.Error == "" {
			sp.Error = "error"
		}
	}
	for _, a := range s.Attributes() {
		sp.Attrs[string(a.Key)] = a.Value.String()
	}
	r.mu.Lock()
	sp.Seq = r.next
	r.next++
	if len(r.spans) < cap(r.spans) {
		r.spans = append(r.spans, sp)
	} else {
		r.spans[(sp.Seq-1)%uint64(cap(r.spans))] = sp
	}
	close(r.notify)
	r.notify = make(chan struct{})
	r.mu.Unlock()
}

// Since returns the spans after seq whose name starts with prefix (empty: all), the oldest first, and a channel
// that closes at the next span.
func (r *SpanRing) Since(seq uint64, prefix string) ([]Span, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Span
	first := r.next - uint64(len(r.spans))
	for s := max(seq+1, first); s < r.next; s++ {
		sp := r.spans[(s-1)%uint64(cap(r.spans))]
		if prefix == "" || len(sp.Name) >= len(prefix) && sp.Name[:len(prefix)] == prefix {
			out = append(out, sp)
		}
	}
	return out, r.notify
}

// NewTracerProvider returns the tracer provider of a node: sampled (SampleRatio, the parent decides first), into
// the ring.
func NewTracerProvider(service, nodeID, version string, ring *SpanRing) *sdktrace.TracerProvider {
	res := resource.NewSchemaless(semconv.ServiceName(service), semconv.ServiceVersion(version),
		semconv.ServiceInstanceID(nodeID))
	return sdktrace.NewTracerProvider(sdktrace.WithResource(res), sdktrace.WithSpanProcessor(ring),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(SampleRatio))))
}

// Export is the OTLP export of a node (plans/12): it can change while the node runs (a network setting).
type Export struct {
	tp      *sdktrace.TracerProvider
	service string
	nodeID  string
	log     *slog.Logger

	mu       sync.Mutex
	endpoint string
	spans    sdktrace.SpanProcessor
	logs     *sdklog.LoggerProvider
	handler  atomic.Pointer[slog.Handler] // the OTLP log handler, or nil
}

// NewExport returns an export without endpoint for tp.
func NewExport(tp *sdktrace.TracerProvider, service, nodeID string, log *slog.Logger) *Export {
	return &Export{tp: tp, service: service, nodeID: nodeID, log: log}
}

// Set changes the endpoint (an https:// URL of an OTLP/HTTP collector; empty: no export). The exporters drop data
// when the collector is slow or not available (bounded queues; plans/12: monitoring must not affect the node).
func (e *Export) Set(ctx context.Context, endpoint string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if endpoint == e.endpoint {
		return nil
	}
	if e.spans != nil {
		e.tp.UnregisterSpanProcessor(e.spans)
		_ = e.spans.Shutdown(ctx)
		e.spans = nil
	}
	e.handler.Store(nil)
	if e.logs != nil {
		_ = e.logs.Shutdown(ctx)
		e.logs = nil
	}
	e.endpoint = endpoint
	if endpoint == "" {
		return nil
	}
	tex, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(endpoint+"/v1/traces"))
	if err != nil {
		return fmt.Errorf("telemetry: OTLP traces: %w", err)
	}
	lex, err := otlploghttp.New(ctx, otlploghttp.WithEndpointURL(endpoint+"/v1/logs"))
	if err != nil {
		return fmt.Errorf("telemetry: OTLP logs: %w", err)
	}
	e.spans = sdktrace.NewBatchSpanProcessor(tex, sdktrace.WithMaxQueueSize(2048))
	e.tp.RegisterSpanProcessor(e.spans)
	res := resource.NewSchemaless(semconv.ServiceName(e.service), semconv.ServiceInstanceID(e.nodeID))
	e.logs = sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(sdklog.NewBatchProcessor(lex,
		sdklog.WithMaxQueueSize(2048))))
	h := slog.Handler(otelslog.NewHandler(e.service, otelslog.WithLoggerProvider(e.logs)))
	e.handler.Store(&h)
	e.log.Info("OTLP export", "endpoint", endpoint)
	return nil
}

// Handler returns a slog handler that writes to next and, when the export has an endpoint, to OTLP.
func (e *Export) Handler(next slog.Handler) slog.Handler { return &exportHandler{e: e, next: next} }

type exportHandler struct {
	e     *Export
	next  slog.Handler
	attrs []slog.Attr
	group string
}

func (h *exportHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return h.next.Enabled(ctx, l)
}

func (h *exportHandler) Handle(ctx context.Context, r slog.Record) error {
	if p := h.e.handler.Load(); p != nil {
		o := *p
		if len(h.attrs) > 0 {
			o = o.WithAttrs(h.attrs)
		}
		if h.group != "" {
			o = o.WithGroup(h.group)
		}
		_ = o.Handle(ctx, r.Clone())
	}
	return h.next.Handle(ctx, r)
}

func (h *exportHandler) WithAttrs(a []slog.Attr) slog.Handler {
	return &exportHandler{e: h.e, next: h.next.WithAttrs(a), attrs: append(append([]slog.Attr{}, h.attrs...), a...), group: h.group}
}

func (h *exportHandler) WithGroup(g string) slog.Handler {
	return &exportHandler{e: h.e, next: h.next.WithGroup(g), attrs: h.attrs, group: g}
}

// Attr returns a string attribute for a span.
func Attr(k, v string) attribute.KeyValue { return attribute.String(k, v) }
