package embed

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/callertable"
	"github.com/scm2342/magrathea/pkg/serviceid"
)

// doneConn is the part of an accepted connection that the command workload run uses (plan 78 §4.8).
type doneConn interface {
	Done() <-chan struct{}
	Err() error
}

// TestDoneAfterRecheck (plan 78 §4.8): a recheck after a new caller table closes Done of a connection whose identity
// changed, with ErrIdentityChanged; a close of the application closes Done with another reason.
func TestDoneAfterRecheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{3}, 32)
	table := &apiv1.K8SIdentityConfig{Service: "app", Callers: []*apiv1.ServiceCaller{{Ip4: "127.0.0.1",
		Kind: "device", Name: "laptop", Login: "alice", CertName: "laptop.alice.home.internal", NebulaPubkey: key}}}
	in := &Instance{log: slog.New(slog.DiscardHandler), fp: bytes.Repeat([]byte{0xab}, 32), conns: map[*conn]bool{},
		running: make(chan struct{}), bundle: &apiv1.ConfigBundle{WorkloadIdentity: table}}
	in.peerCert = func(netip.Addr) *callertable.PeerCert {
		return &callertable.PeerCert{Name: "laptop.alice.home.internal", Key: key, Groups: []string{"u:alice"}}
	}
	l, err := in.Listen(443)
	if err != nil {
		t.Fatal(err)
	}
	l.started(ln, nil)
	defer l.Close()
	var accepted []net.Conn
	for range 2 {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		a, id, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if id.Login != "alice" {
			t.Fatalf("identity %+v", id)
		}
		accepted = append(accepted, a)
	}
	first, ok := accepted[0].(doneConn)
	if !ok {
		t.Fatalf("an accepted connection has no Done: %T", accepted[0])
	}
	second := accepted[1].(doneConn)
	select {
	case <-first.Done():
		t.Fatal("Done is closed before a close")
	default:
	}
	if first.Err() != nil {
		t.Errorf("Err before a close: %v", first.Err())
	}
	_ = accepted[1].Close()
	waitDone(t, second)
	if err := second.Err(); err == nil || errors.Is(err, ErrIdentityChanged) {
		t.Errorf("the reason of a close of the application: %v", err)
	}
	in.mu.Lock()
	in.bundle = &apiv1.ConfigBundle{WorkloadIdentity: &apiv1.K8SIdentityConfig{Service: "app"}}
	in.mu.Unlock()
	in.recheck()
	waitDone(t, first)
	if !errors.Is(first.Err(), ErrIdentityChanged) {
		t.Errorf("the reason of a close of the recheck: %v", first.Err())
	}
	_ = accepted[0].Close() // a second close keeps the reason
	if !errors.Is(first.Err(), ErrIdentityChanged) {
		t.Errorf("the reason after a second close: %v", first.Err())
	}
}

// waitDone waits for Done of a connection.
func waitDone(t *testing.T, c doneConn) {
	t.Helper()
	select {
	case <-c.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Done is not closed")
	}
}

// memListener is a listener in the memory: the test selects the address of each caller (macOS and the BSDs have only
// 127.0.0.1 on the loopback interface).
type memListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

type memConn struct {
	net.Conn
	remote net.Addr
}

func (c *memConn) RemoteAddr() net.Addr { return c.remote }

func (l *memListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *memListener) Close() error { l.once.Do(func() { close(l.done) }); return nil }

func (l *memListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443} }

// TestMaxConnsPerCaller (plan 78 §4.6, question 668): with the limit 2, the third connection of one caller ends at
// once (before the queue: nothing accepts), and a connection of another caller waits in the queue; a close frees the
// place of the caller.
func TestMaxConnsPerCaller(t *testing.T) {
	ln := &memListener{conns: make(chan net.Conn), done: make(chan struct{})}
	in := &Instance{log: slog.New(slog.DiscardHandler), conns: map[*conn]bool{}, running: make(chan struct{}),
		cfg: Config{MaxConnsPerCaller: 2}, peerCert: func(netip.Addr) *callertable.PeerCert { return nil }}
	l, err := in.Listen(443)
	if err != nil {
		t.Fatal(err)
	}
	l.started(ln, nil)
	defer l.Close()
	port := 40000
	dial := func(src string) net.Conn {
		t.Helper()
		c, server := net.Pipe()
		port++
		ln.conns <- &memConn{Conn: server, remote: &net.TCPAddr{IP: net.ParseIP(src), Port: port}}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	ended := func(c net.Conn) bool {
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		_, err := c.Read(make([]byte, 1))
		return err == io.EOF
	}
	a1, a2, a3 := dial("127.0.0.1"), dial("127.0.0.1"), dial("127.0.0.1")
	b1 := dial("127.0.0.2")
	if ended(a1) || ended(a2) || ended(b1) {
		t.Fatal("a connection under the limit ended")
	}
	if !ended(a3) {
		t.Fatal("the third connection of one caller did not end")
	}
	got := map[string]int{}
	var first net.Conn
	for range 3 {
		c, _, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = c
		}
		got[addrOf(c.RemoteAddr()).String()]++
	}
	if got["127.0.0.1"] != 2 || got["127.0.0.2"] != 1 {
		t.Fatalf("accepted %v", got)
	}
	if addrOf(first.RemoteAddr()).String() == "127.0.0.1" {
		_ = first.Close()
	} else {
		t.Fatal("the first connection is not of the first caller")
	}
	dial("127.0.0.1")
	var accepted atomic.Bool
	go func() {
		if _, _, err := l.Accept(); err == nil {
			accepted.Store(true)
		}
	}()
	for deadline := time.Now().Add(2 * time.Second); !accepted.Load() && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if !accepted.Load() {
		t.Error("a connection after a close of the same caller was not accepted")
	}
}

// TestIdentityJSONGolden (plan 78 step a): the JSON of the identity for the application and for a handler, the same
// bytes as in the library before the move.
func TestIdentityJSONGolden(t *testing.T) {
	for _, c := range []struct {
		name string
		id   *serviceid.Identity
		want string
	}{
		{"none", nil, `{"v":1,"network":"","service":"","kind":"unknown"}`},
		{"device", &serviceid.Identity{V: 2, Network: "ab12", Service: "teapot", Kind: "device", Device: "laptop",
			Login: "alice", Groups: []string{"ops"}, Source: netip.MustParseAddrPort("100.64.0.2:4000")},
			`{"v":1,"network":"ab12","service":"teapot","kind":"device","device":"laptop","login":"alice",` +
				`"groups":["ops"]}`},
		{"node", &serviceid.Identity{V: 1, Network: "ab12", Service: "teapot", Kind: "node", Node: "lh1"},
			`{"v":1,"network":"ab12","service":"teapot","kind":"node","node":"lh1"}`},
	} {
		if got := string(IdentityJSON(c.id)); got != c.want {
			t.Errorf("%s: %s", c.name, got)
		}
	}
}
