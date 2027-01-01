//go:build cgo && linux

package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/scm2342/magrathea/internal/embed"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// TestConfig: the set functions refuse a NUL byte, a wrapping key that has not 32 bytes and a limit outside 1 to
// 65536; the snapshot has the version of the library and a copy of the key.
func TestConfig(t *testing.T) {
	c := &config{}
	if c.setText(fieldJoin, "MGJ1:x\x00y") != codeInvalid || c.setText(99, "x") != codeInvalid {
		t.Error("a NUL byte or an unknown field")
	}
	if c.setText(fieldJoin, " MGJ1:abc\n") != codeOK || c.c.Join != "MGJ1:abc" {
		t.Errorf("the join text: %q", c.c.Join)
	}
	if c.setWrappingKey(make([]byte, 31)) != codeInvalid || c.setMaxConns(0) != codeInvalid ||
		c.setMaxConns(maxConnsLimit+1) != codeInvalid || c.setMaxConns(10) != codeOK {
		t.Error("the checks of the key and the limit")
	}
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	if c.setWrappingKeyFile(file) != codeOK || c.setWrappingKeyFile(file+".missing") != codeInvalid {
		t.Error("the key file")
	}
	s := c.snapshot()
	s.WrappingKey[0] = 1
	if c.c.WrappingKey[0] != 0 || s.Version != Version || s.MaxConns != 10 || s.Log == nil {
		t.Errorf("the snapshot: %+v", s)
	}
	if (&config{}).snapshot().WrappingKey != nil {
		t.Error("a wrapping key without a key")
	}
}

// fakeSink keeps the lines of the log.
type fakeSink struct {
	mu    sync.Mutex
	lines []string
}

func (f *fakeSink) write(level slog.Level, line string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lines = append(f.lines, level.String()+" "+line)
}

// TestLogHandler: one line for each record from Info: the message, the attributes with their groups, quoted values.
func TestLogHandler(t *testing.T) {
	sink := &fakeSink{}
	log := slog.New(&logHandler{sink: sink}).With("instance", "web").WithGroup("conn")
	log.Debug("hidden")
	log.Info("connection refused", "max", 1024, "reason", "the limit", slog.Group("peer", "addr", "10.0.0.1"))
	want := []string{`INFO connection refused instance=web conn.max=1024 conn.reason="the limit" conn.peer.addr=10.0.0.1`}
	if strings.Join(sink.lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("the log:\n%s\nwant:\n%s", strings.Join(sink.lines, "\n"), strings.Join(want, "\n"))
	}
}

// fakeAcceptor gives the connections of a channel.
type fakeAcceptor struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newFakeAcceptor() *fakeAcceptor {
	return &fakeAcceptor{ch: make(chan net.Conn), closed: make(chan struct{})}
}

func (f *fakeAcceptor) Accept() (net.Conn, *serviceid.Identity, error) {
	select {
	case c := <-f.ch:
		return c, &serviceid.Identity{V: 2, Network: "aa", Service: "app", Kind: serviceid.KindDevice, Device: "laptop",
			Login: "alice", Groups: []string{"staff"}}, nil
	case <-f.closed:
		return nil, nil, embed.ErrStopped
	}
}

func (f *fakeAcceptor) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

// tcpPair returns two ends of a TCP connection on the loopback.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

// appConn returns the socket pair end of the application as a net.Conn.
func appConn(t *testing.T, fd int) net.Conn {
	t.Helper()
	f := os.NewFile(uintptr(fd), "app")
	c, err := net.FileConn(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestAccept: accept waits with its time limit, gives the end of a socket pair with the identity as JSON (the
// version 1, without the addresses), and gives the error of the listener after its close or the stop.
func TestAccept(t *testing.T) {
	fa := newFakeAcceptor()
	l := newListener(fa)
	if code, _, _ := l.accept(10); code != codeTimeout {
		t.Errorf("accept without a connection: %d", code)
	}
	caller, overlay := tcpPair(t)
	defer caller.Close()
	go func() { fa.ch <- overlay }()
	code, fd, id := l.accept(5000)
	if code != codeOK || fd < 0 {
		t.Fatalf("accept: %d %d", code, fd)
	}
	var got map[string]any
	if err := json.Unmarshal(id, &got); err != nil || got["v"] != float64(1) || got["login"] != "alice" ||
		got["kind"] != "device" {
		t.Errorf("the identity: %s %v", id, err)
	}
	flags, err := fcntl(fd)
	if err != nil || flags&syscall.FD_CLOEXEC == 0 {
		t.Errorf("the socket pair has no FD_CLOEXEC: %d %v", flags, err)
	}
	app := appConn(t, fd)
	defer app.Close()
	// The data in both directions, and the end of the data of the caller: the application reads EOF and can still
	// answer.
	if _, err := caller.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = caller.(*net.TCPConn).CloseWrite()
	b, err := io.ReadAll(app)
	if err != nil || string(b) != "ping" {
		t.Fatalf("the application read %q %v", b, err)
	}
	if _, err := app.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	_ = app.(*net.UnixConn).CloseWrite()
	b, err = io.ReadAll(caller)
	if err != nil || string(b) != "pong" {
		t.Fatalf("the caller read %q %v", b, err)
	}
	l.close()
	if code, _, _ := l.accept(-1); code != codeStopped {
		t.Errorf("accept after close: %d", code)
	}
	// The stop of the instance: the error of Accept.
	fb := newFakeAcceptor()
	m := newListener(fb)
	_ = fb.Close()
	if code, _, _ := m.accept(-1); code != codeStopped {
		t.Errorf("accept after the stop: %d", code)
	}
	if code, _, _ := m.accept(0); code != codeStopped {
		t.Errorf("accept again after the stop: %d", code)
	}
}

// TestPairAbort: when the connection of the overlay ends with an error (the close after a change of the identity, the
// stop), the end of the application gets the end too, also when the application does not write.
func TestPairAbort(t *testing.T) {
	caller, overlay := tcpPair(t)
	defer caller.Close()
	fd, err := pair(overlay)
	if err != nil {
		t.Fatal(err)
	}
	app := appConn(t, fd)
	defer app.Close()
	_ = overlay.Close() // as the recheck of internal/embed
	_ = app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := app.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the application after the close of the overlay connection: %v", err)
	}
}

// TestIdentityJSON: an identity of the version 2 (signed) gives the version 1 without the addresses; no identity gives
// the kind unknown. The bytes are the bytes of the library before the JSON moved to internal/embed (plan 78 step a).
func TestIdentityJSON(t *testing.T) {
	if got := string(embed.IdentityJSON(nil)); got != `{"v":1,"network":"","service":"","kind":"unknown"}` {
		t.Errorf("no identity: %s", got)
	}
	id := &serviceid.Identity{V: 2, Network: "ab12", Service: "teapot", Kind: "device", Device: "laptop",
		Login: "alice", Groups: []string{"ops"}, Source: netip.MustParseAddrPort("100.64.0.2:4000")}
	want := `{"v":1,"network":"ab12","service":"teapot","kind":"device","device":"laptop","login":"alice",` +
		`"groups":["ops"]}`
	if got := string(embed.IdentityJSON(id)); got != want {
		t.Errorf("a device: %s", got)
	}
}

// fcntl returns the flags of a file descriptor.
func fcntl(fd int) (int, error) {
	r, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_GETFD, 0)
	if e != 0 {
		return 0, e
	}
	return int(r), nil
}

// closeWatch is a TCP connection that reports its Close.
type closeWatch struct {
	*net.TCPConn
	once   sync.Once
	closed chan struct{}
}

func (c *closeWatch) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.TCPConn.Close()
}

// TestPairFullClose (S-628): close(fd) of the application closes the connection of the overlay also when the caller
// stays silent (its place in max_conns is free again); shutdown(SHUT_WR) only ends the data, and the connection stays.
func TestPairFullClose(t *testing.T) {
	for _, full := range []bool{true, false} {
		caller, overlay := tcpPair(t)
		w := &closeWatch{TCPConn: overlay.(*net.TCPConn), closed: make(chan struct{})}
		fd, err := pair(w)
		if err != nil {
			t.Fatal(err)
		}
		if full {
			_ = syscall.Close(fd)
		} else {
			_ = syscall.Shutdown(fd, syscall.SHUT_WR)
		}
		select {
		case <-w.closed:
			if !full {
				t.Error("shutdown(SHUT_WR) closed the connection")
			}
		case <-time.After(3 * time.Second):
			if full {
				t.Error("close(fd) of the application: the connection stays")
			}
		}
		if !full {
			_ = syscall.Close(fd)
			select {
			case <-w.closed:
			case <-time.After(3 * time.Second):
				t.Error("close(fd) after shutdown: the connection stays")
			}
		}
		_ = caller.Close()
	}
}
