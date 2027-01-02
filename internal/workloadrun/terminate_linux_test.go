package workloadrun

import (
	"io"
	"log/slog"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// signalRecorder replaces killGroup: it records the signals and calls next.
type signalRecorder struct {
	mu   sync.Mutex
	sent []syscall.Signal
}

func recordSignals(t *testing.T, next func(pgid, pidfd int, sig syscall.Signal) error) *signalRecorder {
	r := &signalRecorder{}
	old := killGroup
	t.Cleanup(func() { killGroup = old })
	killGroup = func(pgid, pidfd int, sig syscall.Signal) error {
		r.mu.Lock()
		r.sent = append(r.sent, sig)
		r.mu.Unlock()
		if next == nil {
			return old(pgid, pidfd, sig)
		}
		return next(pgid, pidfd, sig)
	}
	return r
}

func (r *signalRecorder) signals() []syscall.Signal {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.sent)
}

// TestTerminateRefused: a signal that the kernel refuses (EPERM: the handlers of another user without CAP_KILL) gives
// a line at the level warn; a group that no longer exists (ESRCH) gives none, and gets no other signal.
func TestTerminateRefused(t *testing.T) {
	for _, c := range []struct {
		err  error
		last syscall.Signal
		warn bool
	}{{syscall.EPERM, sigKill, true}, {syscall.ESRCH, sigTerm, false}, {nil, sigKill, false}} {
		logs := &logBuffer{}
		s := New(Config{Log: slog.New(slog.NewTextHandler(logs, nil))})
		s.killGrace = time.Millisecond
		r := recordSignals(t, func(pgid, _ int, _ syscall.Signal) error {
			if pgid != 4242 {
				t.Errorf("the signal went to %d", pgid)
			}
			return c.err
		})
		g := &group{pgid: 4242, pidfd: -1}
		s.terminate(g)
		g.late.Wait()
		if sent := r.signals(); sent[0] != sigTerm || sent[len(sent)-1] != c.last {
			t.Errorf("%v: the signals %v", c.err, sent)
		}
		if got := strings.Contains(logs.String(), "level=WARN"); got != c.warn {
			t.Errorf("%v: a warn line %v, want %v: %s", c.err, got, c.warn, logs.String())
		}
	}
}

// TestTerminateEmptyGroup: a handler that ended without children gets no late SIGKILL: the number of its group can
// belong to another group then.
func TestTerminateEmptyGroup(t *testing.T) {
	r := recordSignals(t, nil)
	s, _, addr, _ := serve(t, "exit3", Config{})
	_, _ = io.ReadAll(dial(t, addr))
	time.Sleep(s.killGrace + 200*time.Millisecond)
	if sent := r.signals(); !slices.Equal(sent, []syscall.Signal{sigTerm}) {
		t.Errorf("the signals: %v", sent)
	}
}

// TestKillGroupAfterTheLeader: a signal reaches a child in the group after the main process is reaped, through the
// pidfd and through the number, and an empty group gives errNoGroup.
func TestKillGroupAfterTheLeader(t *testing.T) {
	t.Logf("signals to a group through a pidfd: %v", pidfdGroupSignals())
	for _, usePidfd := range []bool{true, false} {
		if usePidfd && !pidfdGroupSignals() {
			continue
		}
		pidfd := -1
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "WORKLOADRUN_HANDLER=child-exit")
		cmd.Stdout = w // the child holds it: the end of the data is the end of the child
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, PidFD: &pidfd}
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
		g := &group{pgid: cmd.Process.Pid, pidfd: pidfd}
		if !usePidfd {
			_ = syscall.Close(pidfd)
			g.pidfd = -1
		}
		if err := g.signal(sigNone); err != nil {
			t.Errorf("pidfd %v: the child in the group: %v", usePidfd, err)
		}
		if err := g.signal(sigKill); err != nil {
			t.Errorf("pidfd %v: SIGKILL: %v", usePidfd, err)
		}
		_ = r.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadAll(r); err != nil {
			t.Errorf("pidfd %v: the child still runs: %v", usePidfd, err)
		}
		_ = r.Close()
		for end := time.Now().Add(5 * time.Second); g.signal(sigNone) != errNoGroup; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Errorf("pidfd %v: the empty group: %v", usePidfd, g.signal(sigNone))
				break
			}
		}
		g.close()
	}
}
