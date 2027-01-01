package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/internal/workloadrun"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// fakeWorkload is a fake instance of workload run: a listener of net.Pipe connections.
type fakeWorkload struct {
	mu       sync.Mutex
	cfg      embed.Config
	started  bool
	stopped  bool
	left     bool
	leaveErr error
	conns    chan net.Conn
	closed   chan struct{}
	once     sync.Once
}

func newFakeWorkload() *fakeWorkload {
	return &fakeWorkload{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (f *fakeWorkload) Listen(uint16) (workloadrun.Listener, error) { return f, nil }
func (f *fakeWorkload) Wait(context.Context) error                  { return nil }
func (f *fakeWorkload) Status() embed.Status {
	return embed.Status{Running: true, Name: "teapot-1.teapot.home.internal"}
}

func (f *fakeWorkload) Stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopped = true
}

func (f *fakeWorkload) Leave(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.left = true
	return f.leaveErr
}

func (f *fakeWorkload) Accept() (net.Conn, *serviceid.Identity, error) {
	select {
	case c := <-f.conns:
		return c, &serviceid.Identity{V: 1, Kind: serviceid.KindUnknown}, nil
	case <-f.closed:
		return nil, nil, net.ErrClosed
	}
}

func (f *fakeWorkload) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

// workloadTest replaces the parts of workload run that change the process or the host: the start of the instance,
// Harden, the user ID and the signals. It returns the fake instance and the channel of the signals.
func workloadTest(t *testing.T, uid int) (*fakeWorkload, chan os.Signal) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("only on Linux")
	}
	f := newFakeWorkload()
	sig := make(chan os.Signal, 2)
	oldStart, oldHarden, oldUID, oldSig := workloadStart, workloadHarden, workloadGetuid, workloadSignals
	workloadStart = func(cfg embed.Config) (workloadInstance, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.cfg, f.started = cfg, true
		return f, nil
	}
	workloadHarden = func() error { return nil }
	workloadGetuid = func() int { return uid }
	workloadSignals = func() (<-chan os.Signal, func()) { return sig, func() {} }
	t.Cleanup(func() {
		workloadStart, workloadHarden, workloadGetuid, workloadSignals = oldStart, oldHarden, oldUID, oldSig
	})
	return f, sig
}

// workloadFiles writes a join file and returns its path, a key directory and the path of a marker file that the
// handler would write (TestWorkloadMarker).
func workloadFiles(t *testing.T) (join, dir, marker string) {
	t.Helper()
	tmp := t.TempDir()
	join = filepath.Join(tmp, "teapot.mgjoin")
	if err := os.WriteFile(join, []byte("MGJ1:test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(tmp, "keys")
	marker = filepath.Join(tmp, "marker")
	t.Setenv("WORKLOAD_TEST_MARKER", marker)
	return join, dir, marker
}

// TestWorkloadMarker is a handler of the tests of workload run: it writes the marker file.
func TestWorkloadMarker(t *testing.T) {
	m := os.Getenv("WORKLOAD_TEST_MARKER")
	if m == "" || os.Getenv("WORKLOAD_TEST_HANDLER") == "" {
		t.Skip("only as a handler")
	}
	_ = os.WriteFile(m, []byte("ran"), 0o600)
}

// TestWorkloadRunRefusals (plan 78 §4.2 step 2): each refusal of the configuration gives exit code 1 and its message;
// the instance does not start and no handler runs. A usage error gives exit code 2.
func TestWorkloadRunRefusals(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		uid  int
		args func(join, dir string) []string
		code int
		want string
	}{
		{"no executable", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-port", "80", "--", "/nonexistent/teapot"}
		}, 1, "the executable"},
		{"not executable", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-port", "80", "--", j}
		}, 1, "the executable"},
		{"no port", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "--", exe}
		}, 1, "-port"},
		{"port out of range", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-port", "70000", "--", exe}
		}, 1, "-port"},
		{"max-handlers", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-port", "80", "-max-handlers", "0", "--", exe}
		}, 1, "-max-handlers"},
		{"max-handlers-per-caller over max-handlers", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-port", "80", "-max-handlers", "4",
				"-max-handlers-per-caller", "5", "--", exe}
		}, 1, "-max-handlers-per-caller"},
		{"timeout", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-port", "80", "-timeout", "500ms", "--", exe}
		}, 1, "-timeout"},
		{"no join file", 1000, func(_, d string) []string {
			return []string{"-state-dir", d, "-port", "80", "--", exe}
		}, 1, "-join-file"},
		{"join file not readable", 1000, func(j, d string) []string {
			return []string{"-join-file", j + ".missing", "-state-dir", d, "-port", "80", "--", exe}
		}, 1, "-join-file"},
		{"no key directory", 1000, func(j, _ string) []string {
			return []string{"-join-file", j, "-port", "80", "--", exe}
		}, 1, "-state-dir"},
		{"a short wrapping key", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-wrapping-key-file", j, "-port", "80", "--", exe}
		}, 1, "32 bytes"},
		{"root", 0, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-port", "80", "--", exe}
		}, 1, "root"},
		{"usage: no executable", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-port", "80"}
		}, 2, "usage"},
		{"usage: an unknown flag", 1000, func(j, d string) []string {
			return []string{"-join-file", j, "-state-dir", d, "-port", "80", "-unknown", "--", exe}
		}, 2, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, _ := workloadTest(t, c.uid)
			join, dir, marker := workloadFiles(t)
			var out bytes.Buffer
			code := run(append([]string{"workload", "run"}, c.args(join, dir)...), &out, &out)
			if code != c.code || !strings.Contains(out.String(), c.want) {
				t.Errorf("exit code %d (want %d): %s", code, c.code, out.String())
			}
			if f.started {
				t.Error("the instance started")
			}
			if _, err := os.Stat(marker); err == nil {
				t.Error("a handler ran")
			}
		})
	}
}

// TestWorkloadRunStart (plan 78 §4.1, §4.2): the configuration of the instance from the flags; the command sends
// READY=1 to NOTIFY_SOCKET when the instance runs; SIGTERM stops the instance with exit code 0.
func TestWorkloadRunStart(t *testing.T) {
	cfg, out := workloadStartStop(t, "-max-handlers", "4", "-max-handlers-per-caller", "2", "-instance", "teapot-1")
	if cfg.Join != "MGJ1:test" || cfg.Instance != "teapot-1" || cfg.MaxConns != 4+64 ||
		cfg.MaxConnsPerCaller != 2 || cfg.Version != Version {
		t.Errorf("the configuration of the instance: %+v", cfg)
	}
	if !strings.Contains(out, "teapot-1.teapot.home.internal") {
		t.Errorf("the log has no instance name: %s", out)
	}
}

// TestWorkloadRunPerCallerDefault: without -max-handlers-per-caller, the limit of one caller is 8 or -max-handlers when
// it is smaller. An admin who sets only -max-handlers 2 gets no refusal (the VM test embed found it).
func TestWorkloadRunPerCallerDefault(t *testing.T) {
	for _, c := range []struct {
		args []string
		want int
	}{
		{nil, 8},
		{[]string{"-max-handlers", "2"}, 2},
		{[]string{"-max-handlers", "8"}, 8},
		{[]string{"-max-handlers", "100"}, 8},
	} {
		cfg, _ := workloadStartStop(t, c.args...)
		if cfg.MaxConnsPerCaller != c.want {
			t.Errorf("%v: the limit of one caller is %d, want %d", c.args, cfg.MaxConnsPerCaller, c.want)
		}
	}
}

// workloadStartStop starts workload run with the flags, waits for READY=1, stops it with a signal and returns the
// configuration of the instance and the log.
func workloadStartStop(t *testing.T, flags ...string) (embed.Config, string) {
	t.Helper()
	f, sig := workloadTest(t, 1000)
	join, dir, _ := workloadFiles(t)
	sockDir, err := os.MkdirTemp("", "notify")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(sockDir)
	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(sockDir, "n"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer notify.Close()
	t.Setenv("NOTIFY_SOCKET", filepath.Join(sockDir, "n"))
	exe, _ := os.Executable()
	var out syncBuffer
	done := make(chan int, 1)
	go func() {
		args := append([]string{"workload", "run", "-join-file", join, "-state-dir", dir, "-port", "80"}, flags...)
		done <- run(append(args, "--", exe, "-test.run=^TestWorkloadMarker$"), &out, &out)
	}()
	_ = notify.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, 64)
	n, err := notify.Read(b)
	if err != nil || string(b[:n]) != "READY=1" {
		t.Fatalf("notify: %q %v; log: %s", b[:n], err, out.String())
	}
	f.mu.Lock()
	cfg := f.cfg
	f.mu.Unlock()
	if cfg.StateDir != dir {
		t.Errorf("the key directory of the instance: %q", cfg.StateDir)
	}
	sig <- os.Interrupt
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit code %d: %s", code, out.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the command did not stop")
	}
	if !f.stopped {
		t.Error("the instance did not stop")
	}
	return cfg, out.String()
}

// TestWorkloadSleep is a handler of the tests of workload run: it sleeps.
func TestWorkloadSleep(t *testing.T) {
	if os.Getenv("WORKLOAD_TEST_SLEEP") == "" {
		t.Skip("only as a handler")
	}
	time.Sleep(time.Hour)
}

// TestWorkloadRunStop (plan 78 §4.7): SIGTERM closes the listener at once; a running handler gets the grace time; a
// second signal skips it; the instance stops (the keys stay) and the exit code is 0.
func TestWorkloadRunStop(t *testing.T) {
	f, sig := workloadTest(t, 1000)
	oldGrace := workloadStopGrace
	workloadStopGrace = time.Hour
	t.Cleanup(func() { workloadStopGrace = oldGrace })
	t.Setenv("WORKLOAD_TEST_SLEEP", "1")
	join, dir, _ := workloadFiles(t)
	exe, _ := os.Executable()
	var out syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"workload", "run", "-join-file", join, "-state-dir", dir, "-port", "80", "--", exe,
			"-test.run=^TestWorkloadSleep$"}, &out, &out)
	}()
	caller, conn := net.Pipe()
	defer caller.Close()
	select {
	case f.conns <- conn:
	case <-time.After(5 * time.Second):
		t.Fatalf("the command does not accept: %s", out.String())
	}
	time.Sleep(300 * time.Millisecond) // the handler starts
	sig <- syscall.SIGTERM
	select {
	case <-f.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the listener did not close")
	}
	select {
	case code := <-done:
		t.Fatalf("the command ended before the grace time: %d", code)
	case <-time.After(500 * time.Millisecond):
	}
	f.mu.Lock()
	stopped := f.stopped
	f.mu.Unlock()
	if stopped {
		t.Error("the instance stopped before the handlers ended")
	}
	sig <- os.Interrupt // the second signal
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit code %d: %s", code, out.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second signal did not end the grace time")
	}
	if !f.stopped || f.left {
		t.Errorf("stopped %v, left %v", f.stopped, f.left)
	}
}

// TestWorkloadLeave (plan 78 §4.7, question 668): leave starts the instance from the key directory, waits until it
// runs and calls Leave; it refuses a key directory that another process uses (the error of the lock), and an error of
// Leave gives exit code 1.
func TestWorkloadLeave(t *testing.T) {
	f, _ := workloadTest(t, 1000)
	join, dir, _ := workloadFiles(t)
	var out bytes.Buffer
	if code := run([]string{"workload", "leave", "-join-file", join, "-state-dir", dir}, &out, &out); code != 0 ||
		!f.left || f.cfg.StateDir != dir || !strings.Contains(out.String(), "left") {
		t.Errorf("leave: %d, left %v: %s", code, f.left, out.String())
	}

	f, _ = workloadTest(t, 1000)
	f.leaveErr = errors.New("embed: leave: no server node answered")
	out.Reset()
	if code := run([]string{"workload", "leave", "-join-file", join, "-state-dir", dir}, &out, &out); code != 1 ||
		!strings.Contains(out.String(), "no server node answered") {
		t.Errorf("an error of Leave: %d: %s", code, out.String())
	}

	workloadTest(t, 1000)
	workloadStart = func(embed.Config) (workloadInstance, error) {
		return nil, errors.New("embed: another process uses the key directory: resource temporarily unavailable")
	}
	out.Reset()
	if code := run([]string{"workload", "leave", "-join-file", join, "-state-dir", dir}, &out, &out); code != 1 ||
		!strings.Contains(out.String(), "another process uses the key directory") ||
		!strings.Contains(out.String(), "stop") {
		t.Errorf("a key directory in use: %d: %s", code, out.String())
	}

	out.Reset()
	if code := run([]string{"workload", "leave", "-join-file", join}, &out, &out); code != 1 ||
		!strings.Contains(out.String(), "-state-dir") {
		t.Errorf("no key directory: %d: %s", code, out.String())
	}
}

// TestWorkloadHandlerUser (plan 78 §4.9, question 667): -handler-user gives the handlers the user, its group and its
// supplementary groups; the command refuses root, its own user, and a command without CAP_SETUID, CAP_SETGID and CAP_KILL;
// without the flag, the command writes a warning at the start.
func TestWorkloadHandlerUser(t *testing.T) {
	workloadTest(t, 1000)
	join, dir, _ := workloadFiles(t)
	exe, _ := os.Executable()
	oldLookup, oldCan := workloadLookupUser, workloadCanSetID
	t.Cleanup(func() { workloadLookupUser, workloadCanSetID = oldLookup, oldCan })
	users := map[string]workloadrun.User{"teapot": {UID: 1001, GID: 1002, Groups: []uint32{1002, 50}},
		"root": {UID: 0, GID: 0}, "app": {UID: 1000, GID: 1000}}
	workloadLookupUser = func(name string) (workloadrun.User, error) {
		if u, ok := users[name]; ok {
			return u, nil
		}
		return workloadrun.User{}, errors.New("user: unknown user " + name)
	}
	can := true
	workloadCanSetID = func() bool { return can }
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	opts := func(user string) workloadRunOptions {
		return workloadRunOptions{joinFile: join, stateDir: dir, port: 80, maxHandlers: 32, maxPerCaller: 8,
			timeout: 30 * time.Second, handlerUser: user}
	}
	_, h, err := workloadConfig(opts("teapot"), []string{exe}, log)
	if err != nil || h.User == nil || h.User.UID != 1001 || h.User.GID != 1002 ||
		!slices.Equal(h.User.Groups, []uint32{1002, 50}) {
		t.Errorf("-handler-user teapot: %+v %v", h.User, err)
	}
	if strings.Contains(logs.String(), "-handler-user") {
		t.Errorf("a warning with -handler-user: %s", logs.String())
	}
	for _, c := range []struct{ user, want string }{{"root", "root"}, {"app", "the user of the command"},
		{"nobody-here", "unknown user"}} {
		if _, _, err := workloadConfig(opts(c.user), []string{exe}, log); err == nil ||
			!strings.Contains(err.Error(), c.want) {
			t.Errorf("-handler-user %s: %v", c.user, err)
		}
	}
	can = false
	if _, _, err := workloadConfig(opts("teapot"), []string{exe}, log); err == nil ||
		!strings.Contains(err.Error(), "CAP_SETUID") {
		t.Errorf("no capabilities: %v", err)
	}
	logs.Reset()
	if _, h, err := workloadConfig(opts(""), []string{exe}, log); err != nil || h.User != nil ||
		!strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "use -handler-user") {
		t.Errorf("no -handler-user: %v %+v: %s", err, h.User, logs.String())
	}
	// The command as root with -handler-user: permitted.
	workloadGetuid = func() int { return 0 }
	can = true
	if _, h, err := workloadConfig(opts("teapot"), []string{exe}, log); err != nil || h.User == nil {
		t.Errorf("root with -handler-user: %v", err)
	}
}
