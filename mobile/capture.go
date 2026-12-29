package mobile

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/scm2342/magrathea/internal/capture"
	"github.com/scm2342/magrathea/internal/zone"
	"google.golang.org/protobuf/encoding/protojson"
)

// The local diagnostic capture of the app (plan 75, ADR-0103): the same file as on the other platforms, with the
// lines of the core, of the agent and of Nebula, the queries of the DNS of the core, the tunnels, the snapshots, and
// the network events of Android (NetworkEvent). The core keeps one writer for all its agents: the app records the
// events also while the VPN is off. During a capture logcat gets the lines from the level debug (question 643).

// captureFile returns the capture of the core; it opens the folder at the first call (a capture before its end goes
// on). nil: the folder can not be opened (the agent tries again and reports the error).
func (c *Core) captureFile() *capture.Capture {
	c.capMu.Lock()
	defer c.capMu.Unlock()
	if f := c.capFile.Load(); f != nil {
		return f
	}
	f, err := capture.Open(filepath.Join(c.dir, "capture"), time.Now)
	if err != nil {
		c.log.Warn("capture: the folder", "error", err)
		return nil
	}
	c.capFile.Store(f)
	if f.Running() {
		c.captureChanged(true)
	}
	return f
}

// captureChanged sets the level of logcat and of the log of Nebula and the observer of the DNS of the core, and
// checks the end of a capture also while the agent does not run.
func (c *Core) captureChanged(active bool) {
	if c.res == nil { // a test without NewCore
		return
	}
	if !active {
		c.res.setObserver(nil)
		if c.level != nil {
			c.level.Set(slog.LevelInfo)
		}
		return
	}
	c.res.setObserver(c.observeDNS)
	if c.level != nil {
		c.level.Set(slog.LevelDebug)
	}
	f := c.capFile.Load()
	if f == nil {
		return
	}
	if d := time.Until(time.UnixMilli(f.Status().UntilMs)); d > 0 {
		time.AfterFunc(d+time.Second, func() {
			if !f.Running() {
				c.captureChanged(false)
				_ = f.Flush()
			}
		})
	}
}

// CaptureStatus returns the state of the local diagnostic capture (JSON of magrathea.local.v1.CaptureStatus: running,
// start_ms, until_ms, end_ms, reason, file, size, error, allowed, locked).
func (c *Core) CaptureStatus() (string, error) {
	a, err := c.agent()
	if err != nil {
		return "", err
	}
	b, err := protojson.Marshal(a.CaptureState())
	return string(b), err
}

// StartCapture starts a capture for forMs milliseconds (0: 30 minutes; at most 24 hours). The client setting
// debug.capture deny refuses it. The capture also runs when the VPN is off: then it has only the events of the app.
func (c *Core) StartCapture(forMs int64) (string, error) {
	a, err := c.agent()
	if err != nil {
		return "", err
	}
	st, err := a.StartCapture(time.Duration(forMs) * time.Millisecond)
	if err != nil {
		return "", appError("The capture did not start: " + err.Error())
	}
	c.log.Info("capture started", "caller", "the app", "until", time.UnixMilli(st.GetUntilMs()).UTC().Format(time.RFC3339))
	b, err := protojson.Marshal(st)
	return string(b), err
}

// StopCapture stops a running capture.
func (c *Core) StopCapture() (string, error) {
	a, err := c.agent()
	if err != nil {
		return "", err
	}
	b, err := protojson.Marshal(a.StopCapture())
	return string(b), err
}

// DeleteCapture deletes the capture file; a running capture stops.
func (c *Core) DeleteCapture() error {
	a, err := c.agent()
	if err != nil {
		return err
	}
	return a.DeleteCapture()
}

// ExportCapture writes the file of the ended capture to path (a file of the cache of the app, for the share sheet).
// It returns the size.
func (c *Core) ExportCapture(path string) (int64, error) {
	a, err := c.agent()
	if err != nil {
		return 0, err
	}
	var b bytes.Buffer
	n, err := a.ExportCapture(&b)
	if errors.Is(err, capture.ErrRunning) {
		return 0, appError("Stop the capture before the export.")
	}
	if errors.Is(err, capture.ErrNoFile) {
		return 0, appError("There is no capture file.")
	}
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		return 0, err
	}
	return n, nil
}

// NetworkEvent records a network event of Android during a capture (the NetworkCallback of the app: available, lost,
// capabilities, link; the VPN: start, stop, restart). detail is text of the app (the interface, the addresses, the
// DNS servers, the transports). Without a capture it does nothing.
func (c *Core) NetworkEvent(event, detail string) {
	f := c.captureFile()
	if f == nil || !f.Running() {
		return
	}
	data := map[string]string{"event": event, "detail": detail, "src": "android"}
	c.mu.Lock()
	a := c.a
	c.mu.Unlock()
	if a != nil {
		a.CaptureRecord(capture.KindEvent, data) // with a snapshot
	} else {
		f.Record(capture.KindEvent, data)
	}
	_ = f.Flush()
}

// observeDNS gives the queries of the DNS of the core to the capture (question 641: with the names).
func (c *Core) observeDNS(q zone.Query) {
	if f := c.capFile.Load(); f != nil {
		f.Record(capture.KindDNS, q)
	}
}
