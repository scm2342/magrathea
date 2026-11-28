package auditexport

import (
	"context"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"

	"github.com/scm2342/magrathea/internal/auditchain"
)

// OTLP is the sink of the OTLP endpoint of the network (plans/12, `admin node settings -otlp`): log records of the
// scope magrathea.audit. Unlike the operational logs, Send waits for the collector: its error keeps the cursor.
type OTLP struct {
	endpoint string
	exp      sdklog.Exporter
	provider *sdklog.LoggerProvider
	logger   otellog.Logger

	mu      sync.Mutex
	records []sdklog.Record // the records of the current Send (collector.OnEmit)
}

// collector is the processor that keeps the emitted records for the synchronous export.
type collector struct{ s *OTLP }

func (c collector) OnEmit(_ context.Context, r *sdklog.Record) error {
	c.s.records = append(c.s.records, r.Clone())
	return nil
}
func (collector) Shutdown(context.Context) error   { return nil }
func (collector) ForceFlush(context.Context) error { return nil }
func (collector) Enabled(context.Context, sdklog.EnabledParameters) bool {
	return true
}

// NewOTLP returns the sink for the endpoint (https://…, or http:// to the loopback: the state machine checks it).
func NewOTLP(ctx context.Context, endpoint, nodeID string) (*OTLP, error) {
	exp, err := otlploghttp.New(ctx, otlploghttp.WithEndpointURL(endpoint+"/v1/logs"),
		otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}), otlploghttp.WithTimeout(10*time.Second))
	if err != nil {
		return nil, fmt.Errorf("auditexport: OTLP: %w", err)
	}
	s := &OTLP{endpoint: endpoint, exp: exp}
	res := resource.NewSchemaless(semconv.ServiceName("magrathea"), semconv.ServiceInstanceID(nodeID))
	s.provider = sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(collector{s}))
	s.logger = s.provider.Logger("magrathea.audit")
	return s, nil
}

// Name is "otlp <endpoint>".
func (s *OTLP) Name() string { return "otlp " + s.endpoint }

// Send exports the events and waits for the collector.
func (s *OTLP) Send(ctx context.Context, events []auditchain.Linked) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = s.records[:0]
	now := time.Now()
	for _, e := range events {
		var r otellog.Record
		r.SetTimestamp(time.UnixMilli(e.TimeMs))
		r.SetObservedTimestamp(now)
		r.SetEventName(e.Action)
		switch Format(e, "")[2] { // the severity of the syslog message: '5' notice, '4' warning, '1' alert
		case '1':
			r.SetSeverity(otellog.SeverityFatal)
		case '4':
			r.SetSeverity(otellog.SeverityWarn)
		default:
			r.SetSeverity(otellog.SeverityInfo)
		}
		body := string(e.Details)
		if body == "" {
			body = e.Action
		}
		r.SetBody(attribute.StringValue(body))
		r.AddAttributes(attribute.String("audit.id", e.ID), attribute.Int64("audit.seq", int64(e.Seq)),
			attribute.String("audit.node", e.NodeID), attribute.String("audit.actor", e.Actor),
			attribute.String("audit.action", e.Action), attribute.String("audit.target", e.Target),
			attribute.String("audit.prev_hash", hex.EncodeToString(e.Prev)), attribute.String("audit.hash", hex.EncodeToString(e.Hash)))
		s.logger.Emit(ctx, r)
	}
	if len(s.records) != len(events) {
		return fmt.Errorf("auditexport: OTLP: %d of %d records", len(s.records), len(events))
	}
	return s.exp.Export(ctx, s.records)
}

// Close stops the exporter.
func (s *OTLP) Close() error {
	_ = s.provider.Shutdown(context.Background())
	return s.exp.Shutdown(context.Background())
}
