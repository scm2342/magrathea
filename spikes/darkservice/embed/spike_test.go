package embed

// The checks of the spike dark-service (plan 73 §9 step a). Each test prints its result with t.Logf; run with -v.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/slackhq/nebula/cert_test"
	"github.com/slackhq/nebula/header"
	"go.yaml.in/yaml/v3"
)

type m = map[string]any

type ca struct {
	crt cert.Certificate
	key []byte
	pem string
}

func newCA(t testing.TB) ca {
	crt, _, key, pem := cert_test.NewTestCaCert(cert.Version2, cert.Curve_CURVE25519, time.Now().Add(-time.Minute),
		time.Now().Add(2*time.Hour), nil, nil, nil)
	return ca{crt: crt, key: key, pem: string(pem)}
}

func freeUDP(t testing.TB) int {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// host is the configuration of one Nebula host.
type host struct {
	name      string
	ip        string
	groups    []string
	port      int
	statics   map[string]string // overlay address -> underlay address
	inbound   []m
	outbound  []m
	recvError string
}

func (h host) yaml(t testing.TB, c ca) string {
	_, _, key, crt := cert_test.NewTestCert(cert.Version2, cert.Curve_CURVE25519, c.crt, c.key, h.name,
		time.Now().Add(-time.Minute), time.Now().Add(time.Hour), []netip.Prefix{netip.MustParsePrefix(h.ip + "/24")},
		nil, h.groups)
	statics := m{}
	for k, v := range h.statics {
		statics[k] = []string{v}
	}
	if h.inbound == nil {
		h.inbound = []m{}
	}
	if h.outbound == nil {
		h.outbound = []m{}
	}
	listen := m{"host": "127.0.0.1", "port": h.port}
	if h.recvError != "" {
		listen["send_recv_error"] = h.recvError
	}
	cfg := m{
		"pki":             m{"ca": c.pem, "cert": string(crt), "key": string(key)},
		"listen":          listen,
		"static_host_map": statics,
		"lighthouse":      m{},
		"firewall":        m{"inbound": h.inbound, "outbound": h.outbound},
		"timers":          m{"pending_deletion_interval": 2, "connection_alive_interval": 2},
		"handshakes":      m{"try_interval": "200ms"},
	}
	b, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

var anyRule = []m{{"proto": "any", "port": "any", "host": "any"}}

func callersRule(group string) []m { return []m{{"proto": "tcp", "port": 7000, "group": group}} }

func start(t testing.TB, h host, c ca) *Instance {
	t.Helper()
	i, err := Start(h.yaml(t, c), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i.Close)
	return i
}

// forwarder forwards UDP from one local port to target and counts the bytes that come back from the target.
type forwarder struct {
	port     int
	fromDark atomic.Int64
}

func newForwarder(t testing.TB, target int) *forwarder {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	up, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: target})
	if err != nil {
		t.Fatal(err)
	}
	f := &forwarder{port: pc.LocalAddr().(*net.UDPAddr).Port}
	var client atomic.Pointer[net.Addr]
	go func() {
		b := make([]byte, 65536)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			client.Store(&a)
			_, _ = up.Write(b[:n])
		}
	}()
	go func() {
		b := make([]byte, 65536)
		for {
			n, err := up.Read(b)
			if err != nil {
				return
			}
			f.fromDark.Add(int64(n))
			if a := client.Load(); a != nil {
				_, _ = pc.WriteTo(b[:n], *a)
			}
		}
	}()
	t.Cleanup(func() { pc.Close(); up.Close() })
	return f
}

// probe sends one packet to the port and reports the bytes of an answer within 1 s.
func probe(t testing.TB, port int, pkt []byte) int {
	c, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(pkt); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 2048)
	n, _ := c.Read(b)
	return n
}

// TestSilence: does the dark instance answer packets without a valid certificate?
func TestSilence(t *testing.T) {
	for _, mode := range []string{"always", "never"} {
		t.Run("send_recv_error="+mode, func(t *testing.T) {
			c := newCA(t)
			port := freeUDP(t)
			start(t, host{name: "dark", ip: "10.9.0.1", port: port, recvError: mode,
				inbound: callersRule("callers")}, c)
			time.Sleep(300 * time.Millisecond)
			garbage := make([]byte, 64)
			_, _ = rand.Read(garbage)
			answers := map[string]int{"garbage": probe(t, port, garbage)}
			for _, typ := range []header.MessageType{header.Message, header.Test, header.LightHouse, header.CloseTunnel,
				header.Control, header.RecvError} {
				pkt := header.Encode(make([]byte, header.Len), header.Version, typ, 0, 0x1234abcd, 7)
				pkt = append(pkt, make([]byte, 32)...)
				answers[fmt.Sprintf("type %d, unknown index", typ)] = probe(t, port, pkt)
			}
			hs := header.Encode(make([]byte, header.Len), header.Version, header.Handshake, header.HandshakeIXPSK0, 0, 1)
			answers["handshake header with garbage"] = probe(t, port, append(hs, garbage...))

			// A real handshake of a host of another CA, and (the control) of a host of the same CA.
			for _, who := range []struct {
				name string
				ca   ca
			}{{"other CA", newCA(t)}, {"same CA (control)", c}} {
				fw := newForwarder(t, port)
				i := start(t, host{name: "probe", ip: "10.9.0.7", port: 0, groups: []string{"callers"},
					statics:  map[string]string{"10.9.0.1": fmt.Sprintf("127.0.0.1:%d", fw.port)},
					outbound: anyRule}, who.ca)
				ctx, cancel := contextTimeout(3 * time.Second)
				conn, err := i.Service.DialContext(ctx, "tcp", "10.9.0.1:7000")
				cancel()
				if err == nil {
					conn.Close()
				}
				answers["handshake, "+who.name] = int(fw.fromDark.Load())
				i.Close()
			}
			for k, v := range answers {
				t.Logf("%-40s answer bytes: %d", k, v)
			}
		})
	}
}

// TestFlowStop: does a removed rule stop a running flow on upstream Nebula, with and without outbound rules on the
// dark instance? The dark instance sends first after the reload (the case of patch 0001).
func TestFlowStop(t *testing.T) {
	for _, outbound := range []struct {
		name  string
		rules []m
	}{{"outbound none", nil}, {"outbound any", anyRule}} {
		t.Run(outbound.name, func(t *testing.T) {
			c := newCA(t)
			port := freeUDP(t)
			dark := host{name: "dark", ip: "10.9.1.1", port: port, recvError: "never", inbound: callersRule("callers"),
				outbound: outbound.rules}
			d := start(t, dark, c)
			caller := start(t, host{name: "caller", ip: "10.9.1.2", groups: []string{"callers"},
				statics: map[string]string{"10.9.1.1": fmt.Sprintf("127.0.0.1:%d", port)}, outbound: anyRule}, c)
			l, err := d.Listen(7000)
			if err != nil {
				t.Fatal(err)
			}
			accepted := make(chan net.Conn, 1)
			go func() {
				s, _, err := l.AcceptConn()
				if err == nil {
					accepted <- s
				}
			}()
			ctx, cancel := contextTimeout(10 * time.Second)
			cc, err := caller.Service.DialContext(ctx, "tcp", "10.9.1.1:7000")
			cancel()
			if err != nil {
				t.Fatal(err)
			}
			sc := <-accepted
			if !exchange(sc, cc, "before") || !exchange(cc, sc, "before") {
				t.Fatal("no data before the reload")
			}
			dark.inbound = callersRule("others") // the rule of the callers is removed
			if err := d.Reload(dark.yaml(t, c)); err != nil {
				t.Fatal(err)
			}
			time.Sleep(200 * time.Millisecond)
			serverFirst := exchange(sc, cc, "after, from the dark instance")
			clientNext := exchange(cc, sc, "after, from the caller")
			t.Logf("after the removal of the rule: data dark->caller arrives: %v; caller->dark arrives: %v",
				serverFirst, clientNext)
		})
	}
}

// exchange writes a line on a and reports whether b reads it within 3 s.
func exchange(a, b net.Conn, msg string) bool {
	_ = a.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if _, err := a.Write([]byte(msg + "\n")); err != nil {
		return false
	}
	_ = b.SetReadDeadline(time.Now().Add(3 * time.Second))
	line, err := bufio.NewReader(b).ReadString('\n')
	return err == nil && strings.TrimSpace(line) == msg
}

// TestThroughput: the overlay connection itself against the socket pair of the library.
func TestThroughput(t *testing.T) {
	const size = 64 << 20
	c := newCA(t)
	port := freeUDP(t)
	d := start(t, host{name: "dark", ip: "10.9.2.1", port: port, recvError: "never", inbound: callersRule("callers")}, c)
	caller := start(t, host{name: "caller", ip: "10.9.2.2", groups: []string{"callers"},
		statics: map[string]string{"10.9.2.1": fmt.Sprintf("127.0.0.1:%d", port)}, outbound: anyRule}, c)
	l, err := d.Listen(7000)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"overlay conn", "socket pair"} {
		got := make(chan time.Duration, 1)
		begin := time.Now()
		go func() {
			var r io.Reader
			if mode == "overlay conn" {
				s, _, err := l.AcceptConn()
				if err != nil {
					got <- 0
					return
				}
				defer s.Close()
				r = s
			} else {
				fd, _, err := l.Accept()
				if err != nil {
					got <- 0
					return
				}
				f := os.NewFile(uintptr(fd), "app")
				defer f.Close()
				r = f
			}
			n, _ := io.Copy(io.Discard, r)
			if n != size {
				t.Errorf("%s: %d bytes", mode, n)
			}
			got <- time.Since(begin)
		}()
		ctx, cancel := contextTimeout(10 * time.Second)
		cc, err := caller.Service.DialContext(ctx, "tcp", "10.9.2.1:7000")
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.CopyN(cc, zeroReader{}, size); err != nil {
			t.Fatal(err)
		}
		cc.Close()
		d := <-got
		t.Logf("%-12s %d MiB in %v: %.0f MiB/s", mode, size>>20, d.Round(time.Millisecond), float64(size>>20)/d.Seconds())
	}
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// TestCProgram: the C library, its size, and a C program without root as the dark instance.
func TestCProgram(t *testing.T) {
	if os.Getenv("SPIKE_C") == "" {
		t.Skip("set SPIKE_C=1 (needs CGO_ENABLED=1 and a C compiler)")
	}
	dir := t.TempDir()
	root, _ := filepath.Abs("..")
	for _, v := range []struct{ out, flags string }{{"libdark.so", ""}, {"libdark-stripped.so", "-s -w"}} {
		cmd := exec.Command("go", "build", "-buildmode=c-shared", "-ldflags="+v.flags, "-o", filepath.Join(dir, v.out), "./lib")
		cmd.Dir, cmd.Env = root, append(os.Environ(), "CGO_ENABLED=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		st, _ := os.Stat(filepath.Join(dir, v.out))
		t.Logf("%-22s %.1f MiB (%s/%s)", v.out, float64(st.Size())/(1<<20), runtime.GOOS, runtime.GOARCH)
	}
	cc := os.Getenv("CC")
	if cc == "" {
		cc = "cc"
	}
	if out, err := exec.Command(cc, "-o", filepath.Join(dir, "demo"), filepath.Join(root, "cdemo", "demo.c"),
		"-I"+dir, "-L"+dir, "-ldark", "-Wl,-rpath,"+dir).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c := newCA(t)
	port := freeUDP(t)
	cfg := filepath.Join(dir, "dark.yml")
	if err := os.WriteFile(cfg, []byte(host{name: "dark", ip: "10.9.3.1", port: port, recvError: "never",
		inbound: callersRule("callers")}.yaml(t, c)), 0o600); err != nil {
		t.Fatal(err)
	}
	demo := exec.Command(filepath.Join(dir, "demo"), cfg, "7000")
	stdout, _ := demo.StdoutPipe()
	var stderr bytes.Buffer
	demo.Stderr = &stderr
	if err := demo.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = demo.Process.Kill(); _ = demo.Wait() })
	lines := make(chan string, 16)
	go func() {
		s := bufio.NewScanner(stdout)
		for s.Scan() {
			lines <- s.Text()
		}
	}()
	waitFor(t, lines, "demo: listening")
	caller := start(t, host{name: "caller-b", ip: "10.9.3.2", groups: []string{"callers", "dev"},
		statics: map[string]string{"10.9.3.1": fmt.Sprintf("127.0.0.1:%d", port)}, outbound: anyRule}, c)
	ctx, cancel := contextTimeout(10 * time.Second)
	conn, err := caller.Service.DialContext(ctx, "tcp", "10.9.3.1:7000")
	cancel()
	if err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("ping\n"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply, _ := io.ReadAll(conn)
	t.Logf("reply of the C program: %q", reply)
	if !strings.Contains(string(reply), `"name":"caller-b"`) {
		t.Fatalf("no identity in the reply")
	}
	for len(lines) > 0 {
		t.Logf("%s", <-lines)
	}
}

func waitFor(t *testing.T, lines chan string, want string) {
	deadline := time.After(15 * time.Second)
	for {
		select {
		case l := <-lines:
			t.Logf("%s", l)
			if l == want {
				return
			}
		case <-deadline:
			t.Fatalf("no line %q", want)
		}
	}
}

func contextTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
