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
	"path/filepath"
	"runtime"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/expfmt"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/capture"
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
	c, err := capture.Open(filepath.Join(a.opt.Dir, "capture"), a.opt.Now)
	if err != nil {
		return err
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

// captureActive reports whether a capture runs.
func (a *Agent) captureActive() bool {
	c := a.capture.Load()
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
			if c := a.capture.Load(); c != nil {
				c.Close()
			}
			return
		case <-tick.C:
		}
		a.captureTick(st)
	}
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
	if s := c.Status(); s.StartMs != st.start { // a new capture
		*st = captureTicker{running: true, start: s.StartMs, lastConnect: s.StartMs}
		if runtime.GOOS != "android" { // the app gives the events of Android (plan 75 step f)
			st.ifaces = interfaces()
		}
		if a.opt.NebulaRunDir != "" {
			st.stream = &nebulalog.StreamReader{Path: filepath.Join(a.opt.NebulaRunDir, nebulalog.StreamName)}
		}
	}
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

// captureLevel writes a new generation, so that the log level of Nebula follows the capture.
func (a *Agent) captureLevel() {
	if err := a.rewrite(a.currentBundle()); err != nil {
		a.log.Warn("capture: the log level of Nebula", "error", err)
	}
}

func (l *localService) StartCapture(ctx context.Context, req *connect.Request[localv1.StartCaptureRequest]) (*connect.Response[localv1.StartCaptureResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if err := l.a.settingsCaller(ctx); err != nil {
		return nil, err
	}
	c := l.a.capture.Load()
	if c == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("the capture is not ready"))
	}
	if allowed, locked := l.a.captureAllowed(); !allowed {
		msg := "the client setting debug.capture is deny"
		if locked {
			msg += " (locked by the admin)"
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New(msg))
	}
	d := time.Duration(req.Msg.GetDurationMs()) * time.Millisecond
	if err := c.Start(d, l.a.captureHeader()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	st := l.a.captureStatus()
	l.a.log.Info("capture started", "caller", p, "until", time.UnixMilli(st.GetUntilMs()).UTC().Format(time.RFC3339))
	l.a.captureLevel()
	return connect.NewResponse(&localv1.StartCaptureResponse{Status: st}), nil
}

func (l *localService) StopCapture(ctx context.Context, _ *connect.Request[localv1.StopCaptureRequest]) (*connect.Response[localv1.StopCaptureResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	if c := l.a.capture.Load(); c != nil && c.Running() {
		l.a.captureSnapshot(c, "stop")
		l.a.captureMetrics(c)
		l.a.log.Info("capture stopped", "caller", p)
		if err := c.Stop("stopped by the user"); err != nil {
			l.a.log.Warn("capture: the end of the file", "error", err)
		}
		l.a.captureLevel()
	}
	return connect.NewResponse(&localv1.StopCaptureResponse{Status: l.a.captureStatus()}), nil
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
	switch {
	case errors.Is(err, capture.ErrRunning):
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, capture.ErrNoFile):
		return nil, connect.NewError(connect.CodeNotFound, err)
	case err != nil:
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&localv1.ExportCaptureResponse{Data: b, Size: size}), nil
}

func (l *localService) DeleteCapture(ctx context.Context, _ *connect.Request[localv1.DeleteCaptureRequest]) (*connect.Response[localv1.DeleteCaptureResponse], error) {
	p, err := peer(ctx)
	if err != nil {
		return nil, err
	}
	c := l.a.capture.Load()
	if c == nil {
		return connect.NewResponse(&localv1.DeleteCaptureResponse{}), nil
	}
	was := c.Running()
	if err := c.Delete(); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	l.a.log.Info("capture deleted", "caller", p)
	if was {
		l.a.captureLevel()
	}
	return connect.NewResponse(&localv1.DeleteCaptureResponse{}), nil
}
