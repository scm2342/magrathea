package connstat

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// via is a value as the ViaSender of Nebula: its String method gives the address, with " (relayed)" for a relay.
type via struct {
	addr    string
	relayed bool
}

func (v via) String() string {
	if v.relayed {
		return v.addr + " (relayed)"
	}
	return v.addr
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTest(t *testing.T) (*Recorder, *slog.Logger, *clock) {
	t.Helper()
	c := &clock{t: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)}
	r := New(Options{Now: c.now})
	return r, slog.New(r.Handler(slog.DiscardHandler)), c
}

var peer = []netip.Addr{netip.MustParseAddr("10.42.0.7")}

// sent is the first "Handshake message sent" line of Nebula: the logger of the host info (With) and the addresses.
func sent(l *slog.Logger, index uint32, addrs ...string) {
	var ap []netip.AddrPort
	for _, a := range addrs {
		ap = append(ap, netip.MustParseAddrPort(a))
	}
	l.With("vpnAddrs", peer, "localIndex", index, "remoteIndex", uint32(0)).
		Info("Handshake message sent", "udpAddrs", ap, "initiatorIndex", index)
}

// received is the line of the initiator at the end of the handshake (continueHandshake), with the patch 0002.
func received(l *slog.Logger, index uint32, from via, d time.Duration, cached, tries int) {
	l.Info("Handshake message received", "vpnAddrs", peer, "from", from, "certName", "laptop",
		"initiatorIndex", index, "responderIndex", uint32(99), "durationNs", d.Nanoseconds(),
		"sentCachedPackets", cached, "tries", tries)
}

func TestDirectConnect(t *testing.T) {
	r, l, c := newTest(t)
	sent(l, 1, "192.0.2.10:4242")
	c.t = c.t.Add(80 * time.Millisecond)
	received(l, 1, via{addr: "192.0.2.10:4242"}, 80*time.Millisecond, 1, 1)
	got := r.Snapshot()
	if len(got) != 1 {
		t.Fatalf("connects: %d, want 1", len(got))
	}
	want := Connect{TimeMs: c.t.UnixMilli(), Peer: "10.42.0.7", Name: "laptop", DurationMs: 80, Path: PathDirect,
		Remote: "192.0.2.10:4242", Tries: 1, Cause: CausePacket}
	if got[0] != want {
		t.Fatalf("connect:\n got %+v\nwant %+v", got[0], want)
	}
}

func TestOldAddressAndRelay(t *testing.T) {
	r, l, _ := newTest(t)
	// The lighthouse gave an old address; the answer came from a new one.
	sent(l, 2, "198.51.100.1:4242")
	received(l, 2, via{addr: "203.0.113.5:4242"}, 2300*time.Millisecond, 0, 4)
	// The direct addresses did not answer: the tunnel is through a relay.
	sent(l, 3, "198.51.100.2:4242")
	received(l, 3, via{addr: "192.0.2.1:4242", relayed: true}, 3*time.Second, 2, 6)
	got := r.Snapshot() // the newest first
	if got[0].Path != PathRelay || got[0].Remote != "192.0.2.1:4242" || got[0].OldAddress || got[0].Tries != 6 {
		t.Fatalf("relay: %+v", got[0])
	}
	if got[1].Path != PathDirect || !got[1].OldAddress || got[1].Cause != CauseNebula || got[1].DurationMs != 2300 {
		t.Fatalf("old address: %+v", got[1])
	}
}

func TestTimeout(t *testing.T) {
	r, l, _ := newTest(t)
	l.With("vpnAddrs", peer, "localIndex", uint32(4), "remoteIndex", uint32(0)).Info("Handshake timed out",
		"udpAddrs", []netip.AddrPort{}, "initiatorIndex", uint32(4), "durationNs", (12 * time.Second).Nanoseconds(),
		"tries", 10)
	got := r.Snapshot()
	if len(got) != 1 || got[0].Path != PathTimeout || got[0].Peer != "10.42.0.7" || got[0].Tries != 10 ||
		got[0].DurationMs != 12000 {
		t.Fatalf("timeout: %+v", got)
	}
}

// The responder logs "Handshake message received" without durationNs: the peer started the tunnel, so it is not a
// connect of this device.
func TestResponderIgnored(t *testing.T) {
	r, l, _ := newTest(t)
	l.Info("Handshake message received", "vpnAddrs", peer, "from", via{addr: "192.0.2.10:4242"},
		"initiatorIndex", uint32(5))
	if got := r.Snapshot(); len(got) != 0 {
		t.Fatalf("connects: %+v", got)
	}
}

func TestNetworkChange(t *testing.T) {
	r, l, c := newTest(t)
	r.MarkNetworkChange()
	c.t = c.t.Add(10 * time.Second)
	sent(l, 6, "192.0.2.10:4242")
	received(l, 6, via{addr: "192.0.2.10:4242"}, 100*time.Millisecond, 1, 1)
	// Long after the change: the cause is the packet again.
	c.t = c.t.Add(5 * time.Minute)
	sent(l, 7, "192.0.2.10:4242")
	received(l, 7, via{addr: "192.0.2.10:4242"}, 100*time.Millisecond, 1, 1)
	got := r.Snapshot()
	if got[1].Cause != CauseNetwork || got[0].Cause != CausePacket {
		t.Fatalf("causes: %s, %s", got[1].Cause, got[0].Cause)
	}
}

// The local addresses of the host change between two handshakes (the desktops: Nebula sees no event of the network).
func TestAddressChange(t *testing.T) {
	addrs := []string{"192.0.2.50"}
	c := &clock{t: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)}
	r := New(Options{Now: c.now, LocalAddrs: func() []string { return addrs }})
	l := slog.New(r.Handler(slog.DiscardHandler))
	sent(l, 8, "192.0.2.10:4242")
	received(l, 8, via{addr: "192.0.2.10:4242"}, time.Millisecond, 1, 1)
	addrs = []string{"198.51.100.50"}
	sent(l, 9, "192.0.2.10:4242")
	received(l, 9, via{addr: "192.0.2.10:4242"}, time.Millisecond, 1, 1)
	got := r.Snapshot()
	if got[1].Cause != CausePacket || got[0].Cause != CauseNetwork {
		t.Fatalf("causes: %s, %s", got[1].Cause, got[0].Cause)
	}
}

func TestLimit(t *testing.T) {
	r, l, _ := newTest(t)
	for i := range Max + 20 {
		sent(l, uint32(i), "192.0.2.10:4242")
		received(l, uint32(i), via{addr: "192.0.2.10:4242"}, time.Duration(i)*time.Millisecond, 1, 1)
	}
	got := r.Snapshot()
	if len(got) != Max || got[0].DurationMs != Max+19 || got[Max-1].DurationMs != 20 {
		t.Fatalf("len %d, newest %d, oldest %d", len(got), got[0].DurationMs, got[len(got)-1].DurationMs)
	}
	// The handshakes without an end do not grow without a limit.
	for i := range 3 * maxPending {
		sent(l, uint32(10000+i), "192.0.2.10:4242")
	}
	if n := r.pendingLen(); n > maxPending {
		t.Fatalf("pending: %d", n)
	}
}

// The other lines go to the next handler without a change; the recorder enables only the level info (for the lines
// of the handshakes), and the next handler gets only the levels that it wants.
func TestPassThrough(t *testing.T) {
	var n int
	r := New(Options{})
	l := slog.New(r.Handler(countHandler{n: &n, min: slog.LevelInfo}))
	l.Info("Firewall loaded")
	received(l, 1, via{addr: "192.0.2.10:4242"}, time.Millisecond, 1, 1)
	if n != 2 {
		t.Fatalf("lines to the next handler: %d", n)
	}
	if l.Enabled(t.Context(), slog.LevelDebug) {
		t.Fatal("debug enabled")
	}
	// The log of Nebula at the level warning: the recorder still reads the lines, the log does not get them.
	n = 0
	r = New(Options{})
	l = slog.New(r.Handler(countHandler{n: &n, min: slog.LevelWarn}))
	sent(l, 2, "192.0.2.10:4242")
	received(l, 2, via{addr: "192.0.2.10:4242"}, time.Millisecond, 1, 1)
	if n != 0 || len(r.Snapshot()) != 1 {
		t.Fatalf("warning: %d lines in the log, %d connects", n, len(r.Snapshot()))
	}
}

type countHandler struct {
	n   *int
	min slog.Level
}

func (h countHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.min }
func (h countHandler) Handle(context.Context, slog.Record) error    { *h.n++; return nil }
func (h countHandler) WithAttrs([]slog.Attr) slog.Handler           { return h }
func (h countHandler) WithGroup(string) slog.Handler                { return h }

func TestFile(t *testing.T) {
	r, l, c := newTest(t)
	path := filepath.Join(t.TempDir(), FileName)
	if err := r.Flush(path); err != nil { // nothing yet: no file
		t.Fatal(err)
	}
	sent(l, 1, "192.0.2.10:4242")
	received(l, 1, via{addr: "192.0.2.10:4242"}, 80*time.Millisecond, 1, 1)
	if err := r.Flush(path); err != nil {
		t.Fatal(err)
	}
	got, at, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].DurationMs != 80 || !at.Equal(c.t) {
		t.Fatalf("file: %+v at %v", got, at)
	}
}

// TestRunStartsEmpty: a new recorder (after a restart of Nebula) replaces the file of the old one at once.
func TestRunStartsEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	old, l, _ := newTest(t)
	sent(l, 1, "192.0.2.10:4242")
	received(l, 1, via{addr: "192.0.2.10:4242"}, time.Millisecond, 1, 1)
	if err := old.Flush(path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go New(Options{}).Run(ctx, path) // Run writes at once
	var got []Connect
	var err error
	for range 100 {
		if got, _, err = ReadFile(path); err == nil && len(got) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("after the restart: %+v, %v", got, err)
}

// TestReset (R-16): Reset deletes the connects and the waiting handshakes, and the next flush writes the empty list.
func TestReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	r, l, _ := newTest(t)
	sent(l, 1, "192.0.2.10:4242")
	received(l, 1, via{addr: "192.0.2.10:4242"}, time.Millisecond, 1, 1)
	sent(l, 2, "192.0.2.11:4242")
	if err := r.Flush(path); err != nil {
		t.Fatal(err)
	}
	r.Reset()
	if got := r.Snapshot(); len(got) != 0 || r.pendingLen() != 0 {
		t.Fatalf("after Reset: %+v, %d waiting", got, r.pendingLen())
	}
	if err := r.Flush(path); err != nil {
		t.Fatal(err)
	}
	if got, _, err := ReadFile(path); err != nil || len(got) != 0 {
		t.Fatalf("the file after Reset: %+v, %v", got, err)
	}
}

// TestClose (R-16): the stop of Nebula deletes the file, and no later write makes it again.
func TestClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	r, l, _ := newTest(t)
	sent(l, 1, "192.0.2.10:4242")
	received(l, 1, via{addr: "192.0.2.10:4242"}, time.Millisecond, 1, 1)
	if err := r.Flush(path); err != nil {
		t.Fatal(err)
	}
	r.Close(path)
	sent(l, 2, "192.0.2.10:4242")
	received(l, 2, via{addr: "192.0.2.10:4242"}, time.Millisecond, 1, 1)
	if err := r.Flush(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the file after Close: %v", err)
	}
	// Run ends with Close too.
	r2 := New(Options{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { r2.Run(ctx, path); close(done) }()
	for range 100 {
		if _, err := os.Stat(path); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("the file after the end of Run: %v", err)
	}
}

// TestFlushFailedStaysDirty: a write that fails (on Windows: a reader has the file open during the rename) keeps the
// connects for the next flush; else the file keeps the old values until the next connect.
func TestFlushFailedStaysDirty(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "missing")
	path := filepath.Join(dir, FileName)
	r, l, _ := newTest(t)
	sent(l, 1, "192.0.2.10:4242")
	received(l, 1, via{addr: "192.0.2.10:4242"}, time.Millisecond, 1, 1)
	if err := r.Flush(path); err == nil {
		t.Fatal("the flush into a missing folder succeeded")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := r.Flush(path); err != nil {
		t.Fatal(err)
	}
	if got, _, err := ReadFile(path); err != nil || len(got) != 1 {
		t.Fatalf("the file after the second flush: %+v, %v", got, err)
	}
}
