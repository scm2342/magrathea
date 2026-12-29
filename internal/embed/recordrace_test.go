package embed

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/callertable"
)

// TestCallerAfterRecord (S-637, SR-2026-12-29): a new caller table that comes between the identity of a connection
// and its record in the open connections (the recheck of the new table does not see the connection yet) closes the
// connection: the listener computes the identity again after the record.
func TestCallerAfterRecord(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	table := &apiv1.K8SIdentityConfig{Service: "app", Callers: []*apiv1.ServiceCaller{{Ip4: "127.0.0.1",
		Kind: "device", Name: "laptop", Login: "alice", CertName: "laptop.alice.home.internal",
		NebulaPubkey: bytes.Repeat([]byte{3}, 32)}}}
	in := &Instance{log: slog.New(slog.DiscardHandler), fp: bytes.Repeat([]byte{0xab}, 32), conns: map[*conn]bool{},
		running: make(chan struct{}), bundle: &apiv1.ConfigBundle{WorkloadIdentity: table}}
	var calls atomic.Int32
	in.peerCert = func(netip.Addr) *callertable.PeerCert {
		if calls.Add(1) == 1 { // the new configuration comes now: the caller is not in its table
			in.mu.Lock()
			in.bundle = &apiv1.ConfigBundle{WorkloadIdentity: &apiv1.K8SIdentityConfig{Service: "app"}}
			in.mu.Unlock()
		}
		return &callertable.PeerCert{Name: "laptop.alice.home.internal", Key: bytes.Repeat([]byte{3}, 32),
			Groups: []string{"u:alice"}}
	}
	l, err := in.Listen(443)
	if err != nil {
		t.Fatal(err)
	}
	l.started(ln, nil)
	defer l.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the connection of a caller that the new table does not have stays open: %v", err)
	}
	// Close ends the socket first and frees the place after it: wait for the counter.
	open := -1
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		in.mu.Lock()
		open = in.nconns
		in.mu.Unlock()
		if open == 0 {
			break
		}
	}
	if open != 0 {
		t.Errorf("%d open connections", open)
	}
}
