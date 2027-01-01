package workloadrun

import (
	"log/slog"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestTerminateRefused: a signal that the kernel refuses (EPERM: the handlers of another user without CAP_KILL) gives
// a line at the level warn; a group that no longer exists (ESRCH) gives none.
func TestTerminateRefused(t *testing.T) {
	old := killGroup
	t.Cleanup(func() { killGroup = old })
	for _, c := range []struct {
		err  error
		warn bool
	}{{syscall.EPERM, true}, {syscall.ESRCH, false}, {nil, false}} {
		logs := &logBuffer{}
		s := New(Config{Log: slog.New(slog.NewTextHandler(logs, nil))})
		s.killGrace = time.Millisecond
		sent := make(chan syscall.Signal, 2)
		killGroup = func(pid int, sig syscall.Signal) error {
			if pid != -4242 {
				t.Errorf("the signal went to %d", pid)
			}
			sent <- sig
			return c.err
		}
		s.terminate(4242)
		if <-sent != syscall.SIGTERM || <-sent != syscall.SIGKILL {
			t.Fatal("not SIGTERM, then SIGKILL")
		}
		time.Sleep(10 * time.Millisecond)
		if got := strings.Contains(logs.String(), "level=WARN"); got != c.warn {
			t.Errorf("%v: a warn line %v, want %v: %s", c.err, got, c.warn, logs.String())
		}
	}
}
