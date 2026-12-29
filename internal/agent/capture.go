package agent

// The local diagnostic capture (plan 75, ADR-0103): the user of the device starts it through the agent socket; the
// agent writes its records into the folder capture of its state folder (internal/capture). Nothing of it goes to the
// server nodes. While it runs, Nebula and the agent log at the level debug.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"time"

	"connectrpc.com/connect"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/capture"
	"github.com/scm2342/magrathea/internal/settings"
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

// captureLoop writes the buffered records each second, and writes a new generation when a capture ends (the log
// level of Nebula comes back).
func (a *Agent) captureLoop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	was := a.captureActive()
	for {
		select {
		case <-ctx.Done():
			if c := a.capture.Load(); c != nil {
				c.Close()
			}
			return
		case <-tick.C:
		}
		c := a.capture.Load()
		if c == nil {
			continue
		}
		_ = c.Flush()
		now := c.Running()
		if was && !now {
			a.log.Info("capture ended")
			a.captureLevel()
		}
		was = now
	}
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
