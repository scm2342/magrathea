package main

import (
	"io"
	"log/slog"
	"os/exec"
	"time"
)

// stdinChild is a child of a service that stops when its standard input ends (Windows, plan 52 §4: no SIGTERM; the
// child runs startParentWatch). The service of Windows supervises Nebula with it.
type stdinChild struct {
	path      string
	args, env []string
	dir       string
	out       io.Writer
	log       *slog.Logger
	grace     time.Duration // the time from the end of the input to the kill
	stopped   func()        // after a stop (nil: nothing); for example the removal of what a killed child left

	cmd     *exec.Cmd
	in      io.WriteCloser
	done    chan struct{}
	backoff time.Time // no new start before this time (a child that fails at once)
}

func (c *stdinChild) running() bool {
	if c.done == nil {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// ensure starts the child when want and it does not run (after the backoff), and stops it when not want.
func (c *stdinChild) ensure(want bool) {
	switch {
	case !want && c.running():
		c.log.Info("the child stops", "program", c.args[0])
		c.stop()
	case want && !c.running() && time.Now().After(c.backoff):
		if err := c.start(); err != nil {
			c.log.Error("the child does not start", "program", c.args[0], "error", err)
		}
		c.backoff = time.Now().Add(2 * time.Second) // as RestartSec=2 of the systemd unit
	}
}

func (c *stdinChild) start() error {
	cmd := exec.Command(c.path, c.args...)
	cmd.Env, cmd.Dir = c.env, c.dir
	cmd.Stdout, cmd.Stderr = c.out, c.out
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		in.Close()
		return err
	}
	c.cmd, c.in, c.done = cmd, in, make(chan struct{})
	go func(done chan struct{}) { _ = cmd.Wait(); close(done) }(c.done)
	c.log.Info("the child started", "program", c.args[0], "pid", cmd.Process.Pid)
	return nil
}

// stop ends the input of the child and waits for its end; after grace it kills the child.
func (c *stdinChild) stop() {
	if c.cmd == nil {
		return
	}
	c.in.Close()
	select {
	case <-c.done:
	case <-time.After(c.grace):
		c.log.Warn("the child did not stop: kill", "program", c.args[0], "pid", c.cmd.Process.Pid)
		_ = c.cmd.Process.Kill()
		<-c.done
	}
	c.cmd = nil
	if c.stopped != nil {
		c.stopped()
	}
}
