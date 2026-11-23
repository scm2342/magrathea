package telemetry

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func get(t *testing.T, h http.Handler, path, auth string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func TestHandler(t *testing.T) {
	reg := NewRegistry()
	c := prometheus.NewCounter(prometheus.CounterOpts{Name: "magrathea_test_total", Help: "test"})
	reg.MustRegister(c)
	c.Inc()
	var notReady error
	h := Handler(reg, func(context.Context) error { return notReady }, "s3cret")

	if code, _ := get(t, h, "/metrics", ""); code != http.StatusUnauthorized {
		t.Errorf("metrics without the token: %d", code)
	}
	if code, _ := get(t, h, "/metrics", "Bearer wrong"); code != http.StatusUnauthorized {
		t.Errorf("metrics with a wrong token: %d", code)
	}
	code, body := get(t, h, "/metrics", "Bearer s3cret")
	if code != http.StatusOK || !strings.Contains(body, "magrathea_test_total 1") || !strings.Contains(body, "go_goroutines") {
		t.Errorf("metrics: %d\n%s", code, body)
	}
	if code, _ := get(t, h, "/healthz", ""); code != http.StatusOK {
		t.Errorf("healthz: %d", code)
	}
	if code, _ := get(t, h, "/readyz", ""); code != http.StatusOK {
		t.Errorf("readyz: %d", code)
	}
	notReady = errors.New("no quorum")
	if code, body := get(t, h, "/readyz", ""); code != http.StatusServiceUnavailable || !strings.Contains(body, "no quorum") {
		t.Errorf("readyz when not ready: %d %s", code, body)
	}
	if code, _ := get(t, Handler(reg, nil, ""), "/metrics", ""); code != http.StatusOK {
		t.Errorf("metrics without a token configured: %d", code)
	}
}

func TestNewLogger(t *testing.T) {
	var b bytes.Buffer
	l, err := NewLogger(&b, "json", "warn")
	if err != nil {
		t.Fatal(err)
	}
	l.Info("hidden")
	l.Warn("shown", "k", 1)
	if strings.Contains(b.String(), "hidden") || !strings.Contains(b.String(), `"msg":"shown"`) {
		t.Errorf("log: %s", b.String())
	}
	if _, err := NewLogger(&b, "xml", "info"); err == nil {
		t.Error("format xml accepted")
	}
	if _, err := NewLogger(&b, "text", "loud"); err == nil {
		t.Error("level loud accepted")
	}
}
