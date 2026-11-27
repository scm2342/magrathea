package telemetry

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"go.opentelemetry.io/otel/trace"
)

// TestSpansAndExport (plans/12): a sampled span goes into the ring and, with an endpoint, to OTLP; the logs go to
// OTLP too; without an endpoint, nothing goes out.
func TestSpansAndExport(t *testing.T) {
	var mu sync.Mutex
	paths := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path]++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ring := NewSpanRing(10)
	tp := NewTracerProvider("test", "nod_1", "dev", ring)
	defer func() { _ = tp.Shutdown(context.Background()) }()
	e := NewExport(tp, "test", "nod_1", slog.New(slog.NewTextHandler(io.Discard, nil)))
	log := slog.New(e.Handler(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()
	// A parent that the caller sampled: the span is recorded.
	parent := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2},
		TraceFlags: trace.FlagsSampled, Remote: true})
	sampled := trace.ContextWithRemoteSpanContext(ctx, parent)

	_, sp := tp.Tracer("t").Start(sampled, "before")
	sp.End()
	log.Info("not exported")
	if err := e.Set(ctx, srv.URL); err != nil {
		t.Fatal(err)
	}
	_, sp = tp.Tracer("t").Start(sampled, "magrathea.api.v1.AgentService/Renew")
	sp.SetAttributes(Attr("device", "dev_1"))
	sp.End()
	log.Info("exported", "k", "v")
	if err := e.Set(ctx, ""); err != nil { // the shutdown flushes the exporters
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if paths["/v1/traces"] == 0 || paths["/v1/logs"] == 0 {
		t.Errorf("OTLP requests %v", paths)
	}
	got, _ := ring.Since(0, "magrathea.api")
	if len(got) != 1 || got[0].Attrs["device"] != "dev_1" || got[0].ParentID == "" {
		t.Errorf("ring %+v", got)
	}
	if all, _ := ring.Since(0, ""); len(all) != 2 {
		t.Errorf("ring has %d spans, want 2", len(all))
	}
}
