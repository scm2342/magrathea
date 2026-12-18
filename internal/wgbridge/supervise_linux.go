package wgbridge

import (
	"context"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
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
	for {
		want := bridgeIDs(o.ConfigDir)
		for id, c := range children {
			if !want[id] {
				stopChild(o.Log, id, c)
				delete(children, id)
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
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// bridgeIDs returns the bridges of the configuration directory (directories with a bridge file).
func bridgeIDs(dir string) map[string]bool {
	out := map[string]bool{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		id := e.Name()
		if !strings.HasPrefix(id, "wgb_") || strings.ContainsAny(id, " \t\n/") || len(id) > 64 {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, id, BridgeFile)); err == nil {
			out[id] = true
		}
	}
	return out
}

func startChild(o SuperviseOptions, id string, c *child) error {
	key := filepath.Join(o.KeysDir, id, WGKeyFile)
	if _, err := os.Stat(key + ".enc"); err == nil { // encrypted with nebula-key (ADR-0062)
		key += ".enc"
	}
	args := []string{"wgbridge", "run", "-bridge", filepath.Join(o.ConfigDir, id, BridgeFile),
		"-nebula", filepath.Join(o.ConfigDir, id, NebulaFile), "-key", key}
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
