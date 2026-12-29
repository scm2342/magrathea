package agent

// The local diagnostic capture (plan 75, ADR-0103): the user of the device starts it through the agent socket; the
// agent writes its records into the folder capture of its state folder (internal/capture). Nothing of it goes to the
// server nodes. While it runs, Nebula and the agent log at the level debug.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/expfmt"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/capture"
	"github.com/scm2342/magrathea/internal/generation"
	"github.com/scm2342/magrathea/internal/nebulalog"
	"github.com/scm2342/magrathea/internal/settings"
	"github.com/scm2342/magrathea/internal/zone"
	"google.golang.org/protobuf/encoding/protojson"
)

// captureExportMax is the largest piece of one call of ExportCapture.
const captureExportMax = 1 << 20

// openCapture opens the capture of the state folder: a capture before its end goes on (after a restart of the agent),
// and the lines of the log of the agent go into it.
func (a *Agent) openCapture() error {
	c := a.opt.Capture
	if c == nil {
		var err error
		if c, err = capture.Open(filepath.Join(a.opt.Dir, "capture"), a.opt.Now); err != nil {
			return err
		}
	}
	a.capture.Store(c)
	sink := func(l logLine) {
		src := "agent"
		if l.nebula {
			src = "nebula"
		}
		c.Record(capture.KindLog, map[string]string{"src": src, "level": l.level.String(), "line": l.text})
	}
	a.logs.sink.Store(&sink)
	// The queries of the stub resolver of the zone, with their names (question 641).
	a.stub.SetObserver(func(q zone.Query) { c.Record(capture.KindDNS, q) })
	return nil
}

// captureOf returns the open capture, or the capture of the platform (an agent of the Android core without its loop);
// nil: none.
func (a *Agent) captureOf() *capture.Capture {
	if c := a.capture.Load(); c != nil {
		return c
	}
	return a.opt.Capture
}

// captureActive reports whether a capture runs.
func (a *Agent) captureActive() bool {
	c := a.captureOf()
	return c != nil && c.Running()
}

// captureAllowed returns the value of the client setting debug.capture of the current bundle: allowed, and locked by
// an admin.
func (a *Agent) captureAllowed() (allowed, locked bool) {
	return a.captureAllowedIn(a.currentBundle())
}

func (a *Agent) captureAllowedIn(b *apiv1.ConfigBundle) (allowed, locked bool) {
	a.mu.RLock()
	joined := a.state != nil
	a.mu.RUnlock()
	if !joined {
		return true, false
	}
	e := a.settingValues(b)["debug.capture"]
	return settings.String(e.Value) != "deny", e.Rule == settings.Locked
}

// enforceCapture stops a running capture when the setting debug.capture of the bundle b is deny (after each change
// of the settings and each new bundle).
func (a *Agent) enforceCapture(b *apiv1.ConfigBundle) {
	c := a.capture.Load()
	if c == nil || !c.Running() {
		return
	}
	if allowed, _ := a.captureAllowedIn(b); !allowed {
		_ = c.Stop("the client setting debug.capture is deny")
		a.log.Info("capture stopped: the client setting debug.capture is deny")
	}
}

// captureStatus is the state for the local API.
func (a *Agent) captureStatus() *localv1.CaptureStatus {
	allowed, locked := a.captureAllowed()
	out := &localv1.CaptureStatus{Allowed: allowed, Locked: locked}
	if c := a.capture.Load(); c != nil {
		st := c.Status()
		out.Running, out.StartMs, out.UntilMs, out.EndMs = st.Running, st.StartMs, st.UntilMs, st.EndMs
		out.Reason, out.File, out.Size, out.Error = st.Reason, st.File, st.Size, st.Err
	}
	return out
}

// captureHeader is the first record: the version, the platform, the status, the settings and the configuration.
func (a *Agent) captureHeader() map[string]any {
	m := map[string]any{"agent_version": Version, "platform": runtime.GOOS + "/" + runtime.GOARCH}
	pj := protojson.MarshalOptions{UseProtoNames: true}
	a.mu.RLock()
	joined := a.state != nil
	a.mu.RUnlock()
	if joined {
		if raw, err := pj.Marshal(a.Status()); err == nil {
			m["status"] = json.RawMessage(raw)
		}
		if raw, err := pj.Marshal(a.localSettings()); err == nil {
			m["settings"] = json.RawMessage(raw)
		}
	}
	if b := a.currentBundle(); b != nil {
		m["config_version"], m["config_hash"] = b.GetConfigVersion(), fmt.Sprintf("%x", b.GetConfigHash())
	}
	return m
}

// The times of the periodic records of a capture.
const (
	captureSnapshotEvery = time.Minute
	captureMetricsEvery  = 10 * time.Minute
	captureStreamMax     = 4 << 20 // the bytes of the stream file of Nebula in one tick
)

// captureTicker is the state of the periodic records of one capture.
type captureTicker struct {
	running     bool
	start       int64 // the start of the capture of this state
	stream      *nebulalog.StreamReader
	lastConnect int64
	snapshotAt  time.Time
	metricsAt   time.Time
	ifaces      map[string]ifaceInfo // the interfaces of the last tick (step d); nil on Android
	saved       captureCursor        // the cursor in the file (a restart of the agent goes on from it)
}

// captureCursor is the place of the periodic records of a capture: the stream file of Nebula and the last connect.
// The agent writes it into the capture folder, so that after a restart it does not write the same lines again.
type captureCursor struct {
	Start       int64 `json:"start_ms"`
	StreamOff   int64 `json:"stream_off"`
	StreamSize  int64 `json:"stream_size"`
	LastConnect int64 `json:"last_connect_ms"`
}

const captureCursorFile = "cursor.json"

func (a *Agent) captureCursorPath() string {
	return filepath.Join(a.opt.Dir, "capture", captureCursorFile)
}

// captureLoop writes the periodic records each second, and writes a new generation when a capture ends (the log
// level of Nebula comes back).
func (a *Agent) captureLoop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	st := &captureTicker{running: a.captureActive()}
	for {
		select {
		case <-ctx.Done():
			// The capture of the platform (Options.Capture) stays open: the Android core writes the events of the
			// app also while the VPN is off.
			if c := a.capture.Load(); c != nil && a.opt.Capture == nil {
				c.Close()
			} else if c != nil {
				_ = c.Flush()
			}
			return
		case <-tick.C:
		}
		a.captureTick(st)
	}
}

// saveCaptureCursor writes the cursor when it changed.
func (a *Agent) saveCaptureCursor(st *captureTicker) {
	cur := captureCursor{Start: st.start, LastConnect: st.lastConnect}
	if st.stream != nil {
		cur.StreamOff, cur.StreamSize = st.stream.Position()
	}
	if cur == st.saved {
		return
	}
	b, _ := json.Marshal(cur)
	if err := generation.WriteFileAtomic(a.captureCursorPath(), b, 0o600); err != nil {
		a.log.Warn("capture: the cursor", "error", err)
		return
	}
	st.saved = cur
}

// captureTick writes the records of one second: the new lines of Nebula, the new tunnels, a snapshot each minute and
// the metrics each 10 minutes (both also at the start). Then it writes the buffer into the file.
func (a *Agent) captureTick(st *captureTicker) {
	c := a.capture.Load()
	if c == nil {
		return
	}
	defer func() { _ = c.Flush() }()
	running := c.Running()
	if st.running && !running {
		a.log.Info("capture ended")
		a.captureLevel()
	}
	st.running = running
	if !running {
		return
	}
	now := a.opt.Now()
	if s := c.Status(); s.StartMs != st.start { // a new capture, or the first tick after a restart of the agent
		*st = captureTicker{running: true, start: s.StartMs, lastConnect: s.StartMs}
		if runtime.GOOS != "android" { // the app gives the events of Android (plan 75 step f)
			st.ifaces = interfaces()
		}
		if a.opt.NebulaRunDir != "" {
			st.stream = &nebulalog.StreamReader{Path: filepath.Join(a.opt.NebulaRunDir, nebulalog.StreamName)}
		}
		var cur captureCursor
		if b, err := os.ReadFile(a.captureCursorPath()); err == nil && json.Unmarshal(b, &cur) == nil &&
			cur.Start == s.StartMs {
			st.lastConnect = max(st.lastConnect, cur.LastConnect)
			if st.stream != nil {
				st.stream.SetPosition(cur.StreamOff, cur.StreamSize)
			}
			st.saved = cur
		}
	}
	defer a.saveCaptureCursor(st)
	if st.stream != nil {
		lines, cut, err := st.stream.Next(captureStreamMax)
		if cut {
			c.Record(capture.KindCut, map[string]string{"reason": "the stream file of Nebula started again: lines " +
				"of Nebula can be missing"})
		}
		if err != nil {
			c.Record(capture.KindLog, map[string]string{"src": "agent", "level": "WARN",
				"line": "capture: the stream file of Nebula: " + err.Error()})
		}
		for _, l := range lines {
			c.Record(capture.KindLog, map[string]string{"src": "nebula", "level": nebulalog.LineLevel(l).String(),
				"line": l})
		}
	}
	if st.ifaces != nil {
		if now := interfaces(); now != nil {
			evs := ifaceEvents(st.ifaces, now)
			for _, e := range evs {
				c.Record(capture.KindEvent, e)
			}
			st.ifaces = now
			if len(evs) > 0 {
				a.captureSnapshot(c, "network change")
			}
		}
	}
	pj := protojson.MarshalOptions{UseProtoNames: true}
	for _, cn := range a.connects() {
		if cn.GetTimeMs() <= st.lastConnect {
			continue
		}
		st.lastConnect = cn.GetTimeMs()
		if raw, err := pj.Marshal(cn); err == nil {
			c.Record(capture.KindConnect, json.RawMessage(raw))
		}
	}
	if now.Sub(st.snapshotAt) >= captureSnapshotEvery {
		st.snapshotAt = now
		a.captureSnapshot(c, "periodic")
	}
	if now.Sub(st.metricsAt) >= captureMetricsEvery {
		st.metricsAt = now
		a.captureMetrics(c)
	}
}

// captureSnapshot records the network of the device: the tunnels, the DNS status, the exit node and the host
// configuration (as the scope network of the debug mode), with the cause of the snapshot.
func (a *Agent) captureSnapshot(c *capture.Capture, cause string) {
	status := a.Status()
	m := map[string]any{"cause": cause, "nebula_running": status.GetNebulaRunning(),
		"nebula_error": status.GetNebulaError(), "host": a.hostNetwork()}
	pj := protojson.MarshalOptions{UseProtoNames: true}
	if raw, err := pj.Marshal(&localv1.GetStatusResponse{Tunnels: status.GetTunnels(), Dns: status.GetDns(),
		Exit: status.GetExit(), RouteOverlaps: status.GetRouteOverlaps()}); err == nil {
		m["network"] = json.RawMessage(raw)
	}
	c.Record(capture.KindSnapshot, m)
}

// captureMetrics records the Prometheus text of the agent.
func (a *Agent) captureMetrics(c *capture.Capture) {
	g, ok := a.opt.Registry.(prometheus.Gatherer)
	if !ok {
		return
	}
	mfs, err := g.Gather()
	if err != nil {
		return
	}
	var buf bytes.Buffer
	enc := expfmt.NewEncoder(&buf, expfmt.NewFormat(expfmt.TypeTextPlain))
	for _, mf := range mfs {
		if err := enc.Encode(mf); err != nil {
			return
		}
	}
	c.Record(capture.KindMetrics, map[string]string{"text": buf.String()})
}

// captureLevel writes a new generation, so that the log level of Nebula follows the capture, and tells the platform
// (Options.CaptureChanged: the Android core writes the lines at the level debug to logcat only during a capture).
func (a *Agent) captureLevel() {
	if err := a.rewrite(a.currentBundle()); err != nil {
		a.log.Warn("capture: the log level of Nebula", "error", err)
	}
	if f := a.opt.CaptureChanged; f != nil {
		f(a.captureActive())
	}
}

// The errors of the capture functions.
var (
	errCaptureNotReady = errors.New("the capture is not ready")
	errCaptureDenied   = errors.New("the client setting debug.capture is deny")
	errCaptureLocked   = errors.New("the client setting debug.capture is deny (locked by the admin)")
)

// ensureCapture opens the capture when it is not open (an agent without its loop: the Android core while the VPN is
// off).
func (a *Agent) ensureCapture() (*capture.Capture, error) {
	if c := a.capture.Load(); c != nil {
		return c, nil
	}
	if err := a.openCapture(); err != nil {
		return nil, err
	}
	return a.capture.Load(), nil
}

// CaptureState is the state of the local diagnostic capture (plan 75).
func (a *Agent) CaptureState() *localv1.CaptureStatus {
	_, _ = a.ensureCapture()
	return a.captureStatus()
}

// StartCapture starts a capture for d (0: the default). The setting debug.capture deny refuses it.
func (a *Agent) StartCapture(d time.Duration) (*localv1.CaptureStatus, error) {
	c, err := a.ensureCapture()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errCaptureNotReady, err)
	}
	if allowed, locked := a.captureAllowed(); !allowed {
		if locked {
			return nil, errCaptureLocked
		}
		return nil, errCaptureDenied
	}
	if err := c.Start(d, a.captureHeader()); err != nil {
		return nil, err
	}
	a.captureLevel()
	return a.captureStatus(), nil
}

// StopCapture stops a running capture, after a last snapshot and the metrics.
func (a *Agent) StopCapture() *localv1.CaptureStatus {
	if c, _ := a.ensureCapture(); c != nil && c.Running() {
		a.captureSnapshot(c, "stop")
		a.captureMetrics(c)
		if err := c.Stop("stopped by the user"); err != nil {
			a.log.Warn("capture: the end of the file", "error", err)
		}
		a.captureLevel()
	}
	return a.captureStatus()
}

// DeleteCapture deletes the capture file; a running capture stops.
func (a *Agent) DeleteCapture() error {
	c, err := a.ensureCapture()
	if err != nil {
		return err
	}
	was := c.Running()
	if err := c.Delete(); err != nil {
		return err
	}
	if was {
		a.captureLevel()
	}
	return nil
}

// ExportCapture writes the file of the ended capture to w.
func (a *Agent) ExportCapture(w io.Writer) (int64, error) {
	c, err := a.ensureCapture()
	if err != nil {
		return 0, err
	}
	var off int64
	for {
		b, size, err := c.ReadAt(off, captureExportMax)
		if err != nil {
			return off, err
		}
		if _, err := w.Write(b); err != nil {
			return off, err
		}
		off += int64(len(b))
		if off >= size || len(b) == 0 {
			return off, nil
		}
	}
}

// CaptureRecord writes a record while a capture runs (the Android core: the events of the app and its DNS queries).
// An event also gives a snapshot.
func (a *Agent) CaptureRecord(kind string, data any) {
	c, _ := a.ensureCapture()
	if c == nil || !c.Running() {
		return
	}
	c.Record(kind, data)
	if kind == capture.KindEvent {
		a.captureSnapshot(c, "network change")
	}
}

// captureCode is the connect code of an error of the capture functions.
func captureCode(err error) *connect.Error {
	switch {
	case errors.Is(err, errCaptureDenied), errors.Is(err, errCaptureLocked), errors.Is(err, capture.ErrRunning):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, capture.ErrNoFile):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, errCaptureNotReady):
		return connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewError(connect.CodeInvalidArgument, err)
}

func (l *localService) StartCapture(ctx context.Context, req *connect.Request[localv1.StartCaptureRequest]) (*connect.Response[localv1.StartCaptureResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.settingsCaller(ctx); err != nil {
		return nil, err
	}
	st, err := l.a.StartCapture(time.Duration(req.Msg.GetDurationMs()) * time.Millisecond)
	if err != nil {
		return nil, captureCode(err)
	}
	l.a.log.Info("capture started", "caller", p, "until", time.UnixMilli(st.GetUntilMs()).UTC().Format(time.RFC3339))
	return connect.NewResponse(&localv1.StartCaptureResponse{Status: st}), nil
}

func (l *localService) StopCapture(ctx context.Context, _ *connect.Request[localv1.StopCaptureRequest]) (*connect.Response[localv1.StopCaptureResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if l.a.captureActive() {
		l.a.log.Info("capture stopped", "caller", p)
	}
	return connect.NewResponse(&localv1.StopCaptureResponse{Status: l.a.StopCapture()}), nil
}

func (l *localService) GetCapture(ctx context.Context, _ *connect.Request[localv1.GetCaptureRequest]) (*connect.Response[localv1.GetCaptureResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	return connect.NewResponse(&localv1.GetCaptureResponse{Status: l.a.captureStatus()}), nil
}

func (l *localService) ExportCapture(ctx context.Context, req *connect.Request[localv1.ExportCaptureRequest]) (*connect.Response[localv1.ExportCaptureResponse], error) {
	if _, err := peer(ctx); err != nil {
		return nil, err
	}
	if err := l.a.settingsCaller(ctx); err != nil {
		return nil, err
	}
	c := l.a.capture.Load()
	if c == nil {
		return nil, connect.NewError(connect.CodeNotFound, capture.ErrNoFile)
	}
	b, size, err := c.ReadAt(max(req.Msg.GetOffset(), 0), captureExportMax)
	if err != nil {
		return nil, captureCode(err)
	}
	return connect.NewResponse(&localv1.ExportCaptureResponse{Data: b, Size: size}), nil
}

func (l *localService) DeleteCapture(ctx context.Context, _ *connect.Request[localv1.DeleteCaptureRequest]) (*connect.Response[localv1.DeleteCaptureResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.DeleteCapture(); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	l.a.log.Info("capture deleted", "caller", p)
	return connect.NewResponse(&localv1.DeleteCaptureResponse{}), nil
}
