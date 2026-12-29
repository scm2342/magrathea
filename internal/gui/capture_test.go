package gui

import (
	"context"
	"errors"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

func (f *fake) LocalCapture(context.Context) (*localv1.CaptureStatus, error) {
	if f.capture == nil {
		return &localv1.CaptureStatus{Allowed: true}, nil
	}
	return f.capture, nil
}

func (f *fake) StartLocalCapture(_ context.Context, d time.Duration) (*localv1.CaptureStatus, error) {
	f.record("capture start " + d.String())
	f.capture = &localv1.CaptureStatus{Allowed: true, Running: true, File: true, StartMs: f.now().UnixMilli(),
		UntilMs: f.now().Add(d).UnixMilli()}
	return f.capture, nil
}

func (f *fake) StopLocalCapture(context.Context) (*localv1.CaptureStatus, error) {
	f.record("capture stop")
	if f.capture != nil {
		f.capture.Running, f.capture.EndMs, f.capture.Reason = false, f.now().UnixMilli(), "stopped by the user"
	}
	return f.capture, nil
}

func (f *fake) DeleteLocalCapture(context.Context) error {
	f.record("capture delete")
	f.capture = nil
	return nil
}

func (f *fake) ExportLocalCapture(ctx context.Context, w io.Writer) (int64, error) {
	if d, ok := ctx.Deadline(); ok {
		f.exportLeft = time.Until(d)
	}
	if f.capture == nil || f.capture.GetRunning() {
		return 0, errors.New("capture: the capture runs; stop it first")
	}
	n, err := w.Write([]byte("gzip data"))
	return int64(n), err
}

// TestLocalCapture (plan 75 step e): "This device" starts, stops, exports and deletes the local diagnostic capture;
// the export is a download with a warning before it; the locked setting hides the start.
func TestLocalCapture(t *testing.T) {
	e := newEnv(t)
	e.login()
	body := e.req("GET", "/device", nil, nil).Body.String()
	for _, want := range []string{"Local diagnostic capture", `value="start"`, "never goes to the server nodes"} {
		if !strings.Contains(body, want) {
			t.Errorf("This device has no %q", want)
		}
	}
	e.req("POST", "/device/capture", url.Values{"action": {"start"}, "for": {"1h"}}, nil)
	if !e.f.called("capture start 1h0m0s") {
		t.Fatalf("no start: %q", e.f.calls)
	}
	body = e.req("GET", "/device", nil, nil).Body.String()
	if !strings.Contains(body, "Runs until") || !strings.Contains(body, `value="stop"`) {
		t.Errorf("a running capture:\n%s", body)
	}
	e.req("POST", "/device/capture", url.Values{"action": {"stop"}}, nil)
	body = e.req("GET", "/device", nil, nil).Body.String()
	if !strings.Contains(body, "stopped by the user") || !strings.Contains(body, "/device/capture/export") ||
		!strings.Contains(body, "names that this device looked up") {
		t.Errorf("a stopped capture:\n%s", body)
	}
	r := e.req("POST", "/device/capture/export", url.Values{}, nil)
	if r.Code != 200 || r.Body.String() != "gzip data" ||
		!strings.Contains(r.Header().Get("Content-Disposition"), "attachment; filename=\"magrathea-capture-") ||
		r.Header().Get("Content-Type") != "application/gzip" {
		t.Errorf("the export: %d %q %v", r.Code, r.Body.String(), r.Header())
	}
	e.req("POST", "/device/capture", url.Values{"action": {"delete"}}, nil)
	if !e.f.called("capture delete") {
		t.Errorf("no delete: %q", e.f.calls)
	}
	e.f.capture = &localv1.CaptureStatus{Allowed: false, Locked: true}
	body = e.req("GET", "/device", nil, nil).Body.String()
	if strings.Contains(body, `value="start"`) || !strings.Contains(body, "forbidden by the admin") {
		t.Errorf("the locked setting:\n%s", body)
	}
}

// TestLocalCaptureExportTime (S-657, SR-2026-12-29b): the export of up to 64 MiB has its own time of 10 minutes, not
// the 20 seconds of the other local calls.
func TestLocalCaptureExportTime(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.capture = &localv1.CaptureStatus{File: true}
	e.req("POST", "/device/capture/export", url.Values{}, nil)
	if e.f.exportLeft < 9*time.Minute {
		t.Errorf("the time of the export: %s", e.f.exportLeft)
	}
}
