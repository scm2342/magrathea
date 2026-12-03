package agent

// The switch of `magrathea up` (ADR-0066, plan 41 §2.1): root (`up`) supervises Nebula, and the agent runs as the
// user. `up` does not start Nebula while the file disconnected exists, and it stops a Nebula that runs then. The
// agent stops Nebula at once with a signal (Nebula runs as the same user; the agent cannot signal other processes)
// and waits until the control socket does not answer; for a connect it waits until `up` started Nebula again.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/scm2342/magrathea/internal/nebulactl"
)

// ProcessSwitcher stops and starts the Nebula of `magrathea up`.
type ProcessSwitcher struct {
	PidFile      string // the pid file of Nebula, written by `up`
	NebulaSocket string // the control socket of Nebula
	Poll         time.Duration
}

func (s ProcessSwitcher) answers() bool {
	_, err := nebulactl.New(s.NebulaSocket, time.Second).Version()
	return err == nil
}

func (s ProcessSwitcher) poll() time.Duration {
	if s.Poll > 0 {
		return s.Poll
	}
	return 200 * time.Millisecond
}

// wait polls until answers() is want, or ctx ends.
func (s ProcessSwitcher) wait(ctx context.Context, want bool, what string) error {
	for {
		if s.answers() == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("nebula: %s: %w", what, ctx.Err())
		case <-time.After(s.poll()):
		}
	}
}

// StopNebula sends SIGTERM to Nebula and waits until its control socket does not answer.
func (s ProcessSwitcher) StopNebula(ctx context.Context) error {
	if b, err := os.ReadFile(s.PidFile); err == nil {
		pid, perr := strconv.Atoi(strings.TrimSpace(string(b)))
		if perr == nil && pid > 1 {
			if err := syscall.Kill(pid, syscall.SIGTERM); err != nil && !errors.Is(err, syscall.ESRCH) {
				return fmt.Errorf("nebula: stop pid %d: %w", pid, err)
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return s.wait(ctx, false, "not stopped")
}

// StartNebula waits until `up` started Nebula again (it checks every 5 seconds).
func (s ProcessSwitcher) StartNebula(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return s.wait(ctx, true, "not started by magrathea up")
}
