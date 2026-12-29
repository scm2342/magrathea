package serviceid

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// TestListenMode (S-476, SR-2026-12-22): the supervisor of the proxies has another uid than the backend, and a
// connect needs the write permission on the socket file. With the usual umask 022, Listen still makes a socket
// that each user can connect to: the check of the uid in Accept is the control.
func TestListenMode(t *testing.T) {
	old := syscall.Umask(0o022)
	t.Cleanup(func() { syscall.Umask(old) })
	_, path := listen(t, os.Getuid())
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o666 {
		t.Fatalf("the mode of the socket: %s, want 0666", fi.Mode().Perm())
	}
}

// TestDeadlineKept (S-477, SR-2026-12-22): a read deadline that the backend sets before its first Read still applies
// after the header: the read of the header does not clear it.
func TestDeadlineKept(t *testing.T) {
	l, path := listen(t, os.Getuid())
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		h, _ := Header(src, dst, device())
		_, _ = c.Write(h)
		select { // a caller that sends nothing after the header (at most 5 s: else a failure blocks the test)
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = c.Read(make([]byte, 1))
	if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Fatalf("the read after %v: %v (want the deadline of the backend)", time.Since(start), err)
	}
	if id, err := From(c); err != nil || id.Login != "anna" {
		t.Fatalf("From: %+v, %v", id, err)
	}
	// A deadline of the backend that ends before the header: the read ends at that deadline, not after
	// HeaderTimeout.
	c2done := make(chan struct{})
	defer close(c2done)
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		<-c2done
	}()
	c2, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(100 * time.Millisecond))
	start = time.Now()
	if _, err := c2.Read(make([]byte, 1)); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("the read without a header after %v: %v", time.Since(start), err)
	}
}

// listen makes a listener in a temporary folder (a short path: the limit of a unix socket path is 108 bytes).
func listen(t *testing.T, uid int) (net.Listener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "sid")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	l, err := Listen(path, testPolicy(uid))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, path
}

// TestListen: a peer with the uid of the proxy gets to the backend with its identity.
func TestListen(t *testing.T) {
	l, path := listen(t, os.Getuid())
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		h, _ := Header(src, dst, device())
		_, _ = c.Write(append(h, "hello"...))
		_, _ = io.Copy(io.Discard, c)
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id, err := From(c)
	if err != nil || !id.Attributable() || id.Login != "anna" {
		t.Fatalf("%+v, %v", id, err)
	}
	if a, ok := c.RemoteAddr().(*net.TCPAddr); !ok || a.AddrPort() != src {
		t.Fatalf("the remote address %v", c.RemoteAddr())
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("%q, %v", buf, err)
	}
}

// TestListenOtherUID: a peer with another uid is closed in Accept; it never gets to the backend.
func TestListenOtherUID(t *testing.T) {
	l, path := listen(t, os.Getuid()+1)
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h, _ := Header(src, dst, device())
	_, _ = c.Write(h)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the connection of another uid is open: %d, %v", n, err)
	}
	select {
	case <-accepted:
		t.Fatal("Accept returned the connection of another uid")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestListenBadHeader: a peer with a wrong header gets no data through; Read returns ErrHeader, and the connection
// closes.
func TestListenBadHeader(t *testing.T) {
	l, path := listen(t, os.Getuid())
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write(append(header(0x20, 0x00, nil), "GET / HTTP/1.0\r\n\r\n"...))
		_, _ = io.Copy(io.Discard, c)
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 10)); !errors.Is(err, ErrHeader) {
		t.Fatalf("read: %v", err)
	}
	if _, err := From(c); !errors.Is(err, ErrHeader) {
		t.Fatalf("From: %v", err)
	}
	if _, ok := c.RemoteAddr().(*net.UnixAddr); !ok {
		t.Fatalf("the remote address %v", c.RemoteAddr())
	}
}

// TestListenNoHeader: a header that does not come in time is an error.
func TestListenNoHeader(t *testing.T) {
	old := headerTimeout
	headerTimeout = 200 * time.Millisecond
	t.Cleanup(func() { headerTimeout = old })
	l, path := listen(t, os.Getuid())
	done := make(chan struct{})
	defer close(done)
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		<-done
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := From(c); !errors.Is(err, ErrHeader) {
		t.Fatalf("From: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("no deadline")
	}
}

// TestPeerUID (plan 66 §6): the sender checks the uid of the listener of the backend (SO_PEERCRED of the connected
// socket): the sidecar in a pod and the C library use it.
func TestPeerUID(t *testing.T) {
	_, path := listen(t, os.Getuid())
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if uid, err := PeerUID(c); err != nil || uid != os.Getuid() {
		t.Fatalf("PeerUID: %d, %v (want %d)", uid, err, os.Getuid())
	}
}

// fileListener makes a listener of the test (as a socket unit of systemd makes it: another mode than Listen) and wraps
// it with FileListener.
func fileListener(t *testing.T, uid int) (net.Listener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "sid")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "s.sock")
	ul, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		t.Fatal(err)
	}
	l, err := FileListener(ul, testPolicy(uid))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l, path
}

// TestFileListener (question 614): a listener that the caller made gets the Accept of Listen: the peer with the uid
// of the proxy gets to the backend, and From gives the identity of the header.
func TestFileListener(t *testing.T) {
	l, path := fileListener(t, os.Getuid())
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			return
		}
		defer c.Close()
		h, _ := Header(src, dst, device())
		_, _ = c.Write(append(h, "hello"...))
		_, _ = io.Copy(io.Discard, c)
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	id, err := From(c)
	if err != nil || !id.Attributable() || id.Login != "anna" {
		t.Fatalf("%+v, %v", id, err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("%q, %v", buf, err)
	}
}

// TestFileListenerOtherUID: a peer with another uid is closed in Accept.
func TestFileListenerOtherUID(t *testing.T) {
	l, path := fileListener(t, os.Getuid()+1)
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h, _ := Header(src, dst, device())
	_, _ = c.Write(h)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the connection of another uid is open: %d, %v", n, err)
	}
	select {
	case <-accepted:
		t.Fatal("Accept returned the connection of another uid")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestFileListenerBadHeader: a wrong header closes the connection.
func TestFileListenerBadHeader(t *testing.T) {
	l, path := fileListener(t, os.Getuid())
	peer := make(chan error, 1)
	go func() {
		c, err := net.Dial("unix", path)
		if err != nil {
			peer <- err
			return
		}
		defer c.Close()
		_, _ = c.Write(append(header(0x20, 0x00, nil), "GET / HTTP/1.0\r\n\r\n"...))
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = c.Read(make([]byte, 1))
		peer <- err
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := From(c); !errors.Is(err, ErrHeader) {
		t.Fatalf("From: %v", err)
	}
	// EOF, or a reset: the rest of the request was not read before the close.
	if err := <-peer; !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("the caller after a bad header: %v (want a closed connection)", err)
	}
}

// TestFileListenerKeepsSocket: FileListener does not change the mode of the socket, and Close does not remove the
// socket file (systemd owns it).
func TestFileListenerKeepsSocket(t *testing.T) {
	l, path := fileListener(t, os.Getuid())
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("the mode of the socket: %s, want 0660", fi.Mode().Perm())
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("the socket file after Close: %v", err)
	}
}

// TestListenCloseRemoves: Listen made the socket file, so its Close removes it (Listen uses FileListener).
func TestListenCloseRemoves(t *testing.T) {
	l, path := listen(t, os.Getuid())
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the socket file after Close: %v", err)
	}
}

// testPolicy is the policy of the identity of device() with the sender uid.
func testPolicy(uid int) Policy {
	return Policy{ProxyUID: uid, Network: device().Network, Service: device().Service}
}

// TestListenPolicy (plan 74 step d, question 635): the reader of a unix socket requires the network and the service
// of its policy; a header for another network or service closes the connection. Listen refuses an empty policy.
func TestListenPolicy(t *testing.T) {
	for name, edit := range map[string]func(*Identity){
		"another network": func(id *Identity) { id.Network = "ab12" },
		"another service": func(id *Identity) { id.Service = "gitlab.web2" },
	} {
		t.Run(name, func(t *testing.T) {
			l, path := listen(t, os.Getuid())
			go func() {
				c, err := net.Dial("unix", path)
				if err != nil {
					return
				}
				defer c.Close()
				id := device()
				edit(id)
				h, _ := Header(src, dst, id)
				_, _ = c.Write(append(h, "hello"...))
				_, _ = io.Copy(io.Discard, c)
			}()
			c, err := l.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if id, err := From(c); err == nil || !errors.Is(err, ErrHeader) {
				t.Fatalf("%+v, %v", id, err)
			}
		})
	}
	dir := t.TempDir()
	for _, p := range []Policy{{ProxyUID: 1, Service: "s"}, {ProxyUID: 1, Network: "n"}, {ProxyUID: -1, Network: "n",
		Service: "s"}} {
		if l, err := Listen(filepath.Join(dir, "x.sock"), p); err == nil {
			_ = l.Close()
			t.Errorf("Listen took the policy %+v", p)
		}
	}
}
