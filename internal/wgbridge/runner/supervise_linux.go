package runner

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/runstate"
	"github.com/scm2342/magrathea/internal/wgbridge"
)

// child is the process of one bridge.
type child struct {
	cmd     *exec.Cmd
	done    chan struct{}
	backoff time.Duration
	next    time.Time // the time of the next start after an exit
}

// Supervise runs one process (`magrathea wgbridge run`) for each bridge in the configuration directory, until ctx
// ends. It starts a process again after it stopped (with a growing delay), and stops the process of a bridge that
// is not in the directory any more. The processes inherit the capabilities of the unit; each one makes its own
// network namespace and then drops CAP_SYS_ADMIN.
func Supervise(ctx context.Context, o SuperviseOptions) error {
	poll := o.Poll
	if poll == 0 {
		poll = 2 * time.Second
	}
	children := map[string]*child{}
	defer func() {
		for id, c := range children {
			stopChild(o.Log, id, c)
		}
	}()
	tick := time.NewTicker(poll)
	defer tick.Stop()
	lastReason := ""
	// S-430 (SR-2026-12-18): the state of each bridge for the agent (or the server node), which reports it.
	track := &runstate.Tracker{Dir: o.StatusDir}
	flushErr := ""
	for {
		want := bridgeIDs(o.ConfigDir)
		if ok, reason := wgbridge.RunAllows(o.DataDir, o.ModeFile, time.Now()); !ok {
			// ADR-0090: no bridge outside the firewall mode managed; ADR-0066: none while the user disconnected the
			// device. The bridges that run stop.
			if reason != lastReason && len(want) > 0 {
				o.Log.Warn("the WireGuard bridges do not run", "reason", reason)
			}
			lastReason = reason
			want = map[string]bool{}
			track.SetReason(reason)
		} else {
			lastReason = ""
			track.SetReason("")
		}
		for id, c := range children {
			if !want[id] {
				stopChild(o.Log, id, c)
				delete(children, id)
				track.Gone(id)
			}
		}
		now := time.Now()
		for id := range want {
			c := children[id]
			if c != nil && c.cmd != nil {
				select {
				case <-c.done:
					code := c.cmd.ProcessState.ExitCode()
					o.Log.Warn("a WireGuard bridge stopped", "bridge", id, "code", code)
					c.cmd = nil
					c.backoff = min(max(2*c.backoff, time.Second), time.Minute)
					if code == ExitRestart {
						c.backoff = 0 // a new configuration: at once
					} else {
						track.Exited(id, code, now)
					}
					c.next = now.Add(c.backoff)
				default:
					continue
				}
			}
			if c == nil {
				c = &child{}
				children[id] = c
			}
			if now.Before(c.next) {
				continue
			}
			if err := startChild(o, id, c); err != nil {
				o.Log.Error("start a WireGuard bridge", "bridge", id, "error", err)
				c.backoff = min(max(2*c.backoff, time.Second), time.Minute)
				c.next = now.Add(c.backoff)
				track.Failed(id, err, now)
			} else {
				track.Started(id, now)
			}
		}
		if err := track.Flush(now); err != nil && err.Error() != flushErr {
			o.Log.Warn("the state of the WireGuard bridges for the agent", "error", err)
			flushErr = err.Error()
		} else if err == nil {
			flushErr = ""
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// bridgeIDs returns the bridges of the configuration directory (the files <bridge ID>.pb).
func bridgeIDs(dir string) map[string]bool {
	out := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), wgbridge.BridgeExt)
		if ok && wgbridge.ValidID(id) && e.Type().IsRegular() {
			out[id] = true
		}
	}
	return out
}

func startChild(o SuperviseOptions, id string, c *child) error {
	key := filepath.Join(o.KeysDir, id+wgbridge.WGKeyExt)
	if _, err := os.Stat(key + wgbridge.SealedExt); err == nil { // encrypted with nebula-key (ADR-0062)
		key += wgbridge.SealedExt
	}
	args := []string{"wgbridge", "run", "-bridge", filepath.Join(o.ConfigDir, id+wgbridge.BridgeExt),
		"-nebula", filepath.Join(o.ConfigDir, id+wgbridge.NebulaExt), "-key", key}
	if o.StatusDir != "" {
		args = append(args, "-status", filepath.Join(o.StatusDir, id+".json"))
	}
	cmd := exec.Command(o.Exe, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
	if err := cmd.Start(); err != nil {
		return err
	}
	c.cmd, c.done = cmd, make(chan struct{})
	go func(cmd *exec.Cmd, done chan struct{}) { _ = cmd.Wait(); close(done) }(cmd, c.done)
	o.Log.Info("a WireGuard bridge starts", "bridge", id, "pid", cmd.Process.Pid)
	return nil
}

func stopChild(l *slog.Logger, id string, c *child) {
	if c.cmd == nil {
		return
	}
	_ = c.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-c.done:
	case <-time.After(10 * time.Second):
		_ = c.cmd.Process.Kill()
		<-c.done
	}
	l.Info("a WireGuard bridge stopped", "bridge", id)
}
