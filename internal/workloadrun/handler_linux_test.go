package workloadrun

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// TestMain runs a handler of the tests when WORKLOADRUN_HANDLER is set: the test binary is the handler, so that the
// tests need no shell of the build host (plan 78 §5).
func TestMain(m *testing.M) {
	if mode := os.Getenv("WORKLOADRUN_HANDLER"); mode != "" {
		os.Exit(testHandler(mode))
	}
	os.Exit(m.Run())
}

// testHandler is a handler of the tests. WORKLOADRUN_BEAT is a file: the handler (and its child) append a line to
// it every 20 ms while they run.
func testHandler(mode string) int {
	beat := func(tag string) {
		if f := os.Getenv("WORKLOADRUN_BEAT"); f != "" {
			go func() {
				for {
					if fh, err := os.OpenFile(f, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600); err == nil {
						_, _ = fh.WriteString(tag + "\n")
						_ = fh.Close()
					}
					time.Sleep(20 * time.Millisecond)
				}
			}()
		}
	}
	switch mode {
	case "first-line": // reads only the first line, then answers 256 KiB
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		_, _ = os.Stdout.WriteString("got " + line)
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("x"), 256<<10))
		return 0
	case "close-stdout": // answers, closes its output and goes on
		_, _ = os.Stdout.WriteString("bye\n")
		_ = os.Stdout.Close()
		time.Sleep(5 * time.Second)
		return 0
	case "child-hang": // starts a child that hangs, then hangs
		beat("handler")
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "WORKLOADRUN_HANDLER=sleep", "WORKLOADRUN_BEAT_TAG=child")
		_ = c.Start()
		select {}
	case "sleep":
		beat(os.Getenv("WORKLOADRUN_BEAT_TAG"))
		select {}
	case "child-exit": // starts a child in its group and ends
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "WORKLOADRUN_HANDLER=sleep12")
		c.Stdout = os.Stdout
		_ = c.Start()
		return 0
	case "escape": // a child in its own session keeps the input and does not read it; the handler hangs
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "WORKLOADRUN_HANDLER=sleep12")
		c.Stdin = os.Stdin
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		_ = c.Start()
		time.Sleep(time.Hour)
	case "sleep12":
		time.Sleep(12 * time.Second)
		return 0
	case "exit3":
		return 3
	case "env":
		return envHandler()
	case "echo": // copies its input to its output
		_, _ = io.Copy(os.Stdout, os.Stdin)
		return 0
	}
	return 99
}

// testConn is an accepted connection with Done and Err, as embed.Conn (a TCP connection of the loopback).
type testConn struct {
	*net.TCPConn
	once   sync.Once
	done   chan struct{}
	reason error
}

func (c *testConn) Close() error { return c.closeWith(net.ErrClosed) }

func (c *testConn) closeWith(reason error) error {
	c.once.Do(func() { c.reason = reason; close(c.done) })
	return c.TCPConn.Close()
}

func (c *testConn) Done() <-chan struct{} { return c.done }

func (c *testConn) Err() error {
	select {
	case <-c.done:
		return c.reason
	default:
		return nil
	}
}

var _ embed.Conn = (*testConn)(nil)

// testListener is a listener of the loopback with the identity of the kind unknown; accepted holds the accepted
// connections in their order.
type testListener struct {
	l        *net.TCPListener
	mu       sync.Mutex
	accepted []*testConn
	id       *serviceid.Identity
}

func (l *testListener) Accept() (net.Conn, *serviceid.Identity, error) {
	c, err := l.l.AcceptTCP()
	if err != nil {
		return nil, nil, err
	}
	tc := &testConn{TCPConn: c, done: make(chan struct{})}
	l.mu.Lock()
	l.accepted = append(l.accepted, tc)
	id := l.id
	l.mu.Unlock()
	if id == nil {
		id = &serviceid.Identity{V: 1, Kind: serviceid.KindUnknown}
	}
	return tc, id, nil
}

func (l *testListener) Close() error { return l.l.Close() }

func (l *testListener) conn(i int) *testConn {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		l.mu.Lock()
		if len(l.accepted) > i {
			c := l.accepted[i]
			l.mu.Unlock()
			return c
		}
		l.mu.Unlock()
	}
	return nil
}

// logBuffer is a log for the tests.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// serve starts a server with the test binary as the handler in the mode and returns the address of its listener.
func serve(t *testing.T, mode string, cfg Config) (*Server, *testListener, string, *logBuffer) {
	t.Helper()
	nl, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logs := &logBuffer{}
	cfg.Path = exe
	if cfg.Timeout == 0 {
		cfg.Timeout = 20 * time.Second
	}
	cfg.Log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cfg.Env = append(append(os.Environ(), cfg.Env...), "WORKLOADRUN_HANDLER="+mode)
	s := New(cfg)
	s.killGrace, s.drain = 300*time.Millisecond, 2*time.Second
	tl := &testListener{l: nl}
	served := make(chan error, 1)
	go func() { served <- s.Serve(tl) }()
	t.Cleanup(func() {
		_ = nl.Close()
		s.Shutdown(0, nil)
		select {
		case <-served:
		case <-time.After(10 * time.Second):
			t.Error("Serve did not end")
		}
	})
	return s, tl, nl.Addr().String(), logs
}

func dial(t *testing.T, addr string) *net.TCPConn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*net.TCPConn)
}

// TestHandlerDrain (plan 78 §4.3): a handler that reads only the first line of a request of 1 MiB answers; the caller
// gets the full response and the end of the data, without a reset.
func TestHandlerDrain(t *testing.T) {
	_, _, addr, logs := serve(t, "first-line", Config{})
	c := dial(t, addr)
	sent := make(chan error, 1)
	go func() {
		req := append([]byte("GET /\n"), bytes.Repeat([]byte("b"), 1<<20)...)
		_, err := c.Write(req)
		if err == nil {
			err = c.CloseWrite()
		}
		sent <- err
	}()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("the response: %v (%d bytes); log: %s", err, len(got), logs)
	}
	if want := "got GET /\n" + strings.Repeat("x", 256<<10); string(got) != want {
		t.Errorf("the response has %d bytes, want %d", len(got), len(want))
	}
	if err := <-sent; err != nil {
		t.Errorf("the request: %v", err)
	}
}

// TestHandlerCloseOutput (plan 78 §4.3): a handler that closes its standard output and goes on: the caller gets the
// end of the data at once.
func TestHandlerCloseOutput(t *testing.T) {
	_, _, addr, _ := serve(t, "close-stdout", Config{})
	c := dial(t, addr)
	start := time.Now()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "bye\n" {
		t.Fatalf("%q %v", got, err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("the end of the data after %v", d)
	}
}

// beats returns the number of lines of the heartbeat file with the tag.
func beats(t *testing.T, file, tag string) int {
	t.Helper()
	b, _ := os.ReadFile(file)
	return strings.Count(string(b), tag+"\n")
}

// stopsBeating checks that no process writes the tag into the heartbeat file any more.
func stopsBeating(t *testing.T, file, tag string) bool {
	t.Helper()
	before := beats(t, file, tag)
	time.Sleep(300 * time.Millisecond)
	return beats(t, file, tag) == before
}

// TestHandlerTimeout (plan 78 §4.3, §4.5): a handler that starts a child and hangs: after -timeout neither the
// handler nor the child runs, the connection closes, and the log has a line at the level warn.
func TestHandlerTimeout(t *testing.T) {
	beat := filepath.Join(t.TempDir(), "beat")
	_, _, addr, logs := serve(t, "child-hang", Config{Timeout: time.Second, Env: []string{"WORKLOADRUN_BEAT=" + beat}})
	c := dial(t, addr)
	for deadline := time.Now().Add(5 * time.Second); beats(t, beat, "child") == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the child does not run")
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("the connection after the time limit: %v", err)
	}
	time.Sleep(500 * time.Millisecond) // the grace time of SIGKILL
	if !stopsBeating(t, beat, "handler") || !stopsBeating(t, beat, "child") {
		t.Errorf("a process of the handler runs after the time limit")
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "time limit") {
		t.Errorf("the log: %s", logs)
	}
}

// TestHandlerMax (plan 78 §4.6): with -max-handlers 2, a third connection gets no handler until one ends; the server
// goes on.
func TestHandlerMax(t *testing.T) {
	_, _, addr, _ := serve(t, "echo", Config{MaxHandlers: 2})
	a, b, third := dial(t, addr), dial(t, addr), dial(t, addr)
	for _, c := range []*net.TCPConn{a, b, third} {
		if _, err := c.Write([]byte("hi\n")); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []*net.TCPConn{a, b} {
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || line != "hi\n" {
			t.Fatalf("a handler under the limit: %q %v", line, err)
		}
	}
	_ = third.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := third.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the third connection got a handler: %v", err)
	}
	_ = a.CloseWrite() // the first handler ends
	_ = third.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, err := bufio.NewReader(third).ReadString('\n'); err != nil || line != "hi\n" {
		t.Fatalf("the third connection after the end of a handler: %q %v", line, err)
	}
}

// TestHandlerExitCode (plan 78 §4.3): an exit code 3 gives one line at the level warn with the code.
func TestHandlerExitCode(t *testing.T) {
	_, _, addr, logs := serve(t, "exit3", Config{})
	c := dial(t, addr)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.ReadAll(c)
	var lines []string
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		lines = nil
		for _, l := range strings.Split(logs.String(), "\n") {
			if strings.Contains(l, "level=WARN") {
				lines = append(lines, l)
			}
		}
		if len(lines) > 0 {
			break
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "code=3") {
		t.Errorf("the warn lines: %q", lines)
	}
}

// TestHandlerIdentityChanged (plan 78 §4.8): a close of the connection with ErrIdentityChanged stops a handler that
// neither reads nor writes, with a line at the level info.
func TestHandlerIdentityChanged(t *testing.T) {
	beat := filepath.Join(t.TempDir(), "beat")
	_, tl, addr, logs := serve(t, "sleep", Config{Env: []string{"WORKLOADRUN_BEAT=" + beat,
		"WORKLOADRUN_BEAT_TAG=handler"}})
	dial(t, addr)
	for deadline := time.Now().Add(5 * time.Second); beats(t, beat, "handler") == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the handler does not run")
		}
	}
	_ = tl.conn(0).closeWith(embed.ErrIdentityChanged)
	time.Sleep(time.Second)
	if !stopsBeating(t, beat, "handler") {
		t.Error("the handler runs after the change of the identity")
	}
	if !strings.Contains(logs.String(), "the identity of the caller changed") {
		t.Errorf("the log: %s", logs)
	}
}

// TestHandlerCallerReset (plan 78 §4.3): a reset of the caller stops the handler.
func TestHandlerCallerReset(t *testing.T) {
	beat := filepath.Join(t.TempDir(), "beat")
	_, _, addr, _ := serve(t, "sleep", Config{Env: []string{"WORKLOADRUN_BEAT=" + beat, "WORKLOADRUN_BEAT_TAG=handler"}})
	c := dial(t, addr)
	for deadline := time.Now().Add(5 * time.Second); beats(t, beat, "handler") == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the handler does not run")
		}
	}
	_ = c.SetLinger(0)
	_ = c.Close() // a reset
	time.Sleep(time.Second)
	if !stopsBeating(t, beat, "handler") {
		t.Error("the handler runs after the reset of the caller")
	}
}

// TestHandlerEscapedChildHoldsInput: a child of the handler outside the process group holds the input and does not
// read it, and the caller sent more than the pipe holds. After the time limit, the place of the handler is free.
func TestHandlerEscapedChildHoldsInput(t *testing.T) {
	s, _, addr, logs := serve(t, "escape", Config{Timeout: time.Second, MaxHandlers: 1})
	c := dial(t, addr)
	go func() { _, _ = c.Write(bytes.Repeat([]byte("x"), 4<<20)) }()
	ended := make(chan struct{})
	go func() {
		for strings.Count(logs.String(), "time limit") == 0 {
			time.Sleep(20 * time.Millisecond)
		}
		s.wg.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(6 * time.Second):
		t.Fatalf("the handler keeps its place after the time limit; log: %s", logs)
	}
}
