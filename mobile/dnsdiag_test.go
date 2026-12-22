package mobile

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/overlay/tio"
)

// syncBuffer is a log buffer for the goroutines of the core.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestDNSDiagnosis (question 535): the resolver of the core counts the queries of each path (zone, underlay, tunnel)
// and writes each forward failure into the log with the path, the server and the rcode or the error, but never the
// name of the query.
func TestDNSDiagnosis(t *testing.T) {
	var logs syncBuffer
	r := newResolver()
	r.diag.setLog(slog.New(slog.NewTextHandler(&logs, nil)))
	lh := netip.MustParseAddr("10.87.0.1")
	v := &vpnSettings{Routes: []string{"10.87.0.0/16", "192.168.0.0/16"}}
	r.set(&zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Addresses: []string{"10.87.0.16"},
		Records: []zone.Record{{Name: "nas.home.internal", Type: "A", Value: "10.87.0.20", TTL: 60}}}, []netip.Addr{lh}, v.inTunnel)
	r.forward = func(req *dns.Msg, servers []string) *dns.Msg {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m
	}
	fq := newFakeQueue()
	q := newDNSQueue(fq, r)
	phone := netip.MustParseAddr("10.87.0.16")
	ping := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 87, 0, 16, 10, 87, 0, 1}
	send := func(name string) {
		t.Helper()
		fq.in <- []tio.Packet{{Bytes: queryPacket(t, phone, lh, name)}, {Bytes: ping}}
		if _, err := q.Read(); err != nil {
			t.Fatal(err)
		}
	}

	// The zone: answered, no failure.
	send("nas.home.internal.")
	fq.reply(t)
	// The underlay: the server answers SERVFAIL.
	r.setUpstream([]string{"203.0.113.53"})
	send("secret-underlay.example.")
	fq.reply(t)
	// No server outside the tunnel and none of the same IP version in it: SERVFAIL of the core.
	r.setUpstream(nil)
	send("secret-none.example.")
	fq.reply(t)
	// The tunnel (the server is in the unsafe route): the answer of Nebula is REFUSED.
	r.setUpstream([]string{"192.168.1.1"})
	fq.in <- []tio.Packet{{Bytes: queryPacket(t, phone, lh, "secret-tunnel.example.")}}
	ps, err := q.Read()
	if err != nil || len(ps) != 1 {
		t.Fatalf("read: %d %v", len(ps), err)
	}
	fwd, _ := parseQuery(ps[0].Bytes)
	req := new(dns.Msg)
	if err := req.Unpack(fwd.payload); err != nil {
		t.Fatal(err)
	}
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeRefused)
	b, _ := resp.Pack()
	if _, err := q.Write(udpPacket(fwd.dst, phone, 53, fwd.srcPort, b)); err != nil {
		t.Fatal(err)
	}
	// A second query through the tunnel without an answer: after the timeout, the next query finds it.
	fq.in <- []tio.Packet{{Bytes: queryPacket(t, phone, lh, "secret-timeout.example.")}}
	if _, err := q.Read(); err != nil {
		t.Fatal(err)
	}
	q.mu.Lock()
	for k, e := range q.nat {
		e.at = e.at.Add(-2 * natTimeout)
		q.nat[k] = e
	}
	q.mu.Unlock()
	q.expire(time.Now())

	st := r.diag.snapshot()
	want := map[string]dnsPathCount{
		"zone":     {Queries: 1},
		"underlay": {Queries: 2, Failures: 2},
		"tunnel":   {Queries: 2, Failures: 2},
	}
	for path, w := range want {
		if got := st[path]; got != w {
			t.Errorf("path %s: %+v, want %+v", path, got, w)
		}
	}
	out := logs.String()
	for _, s := range []string{"path=underlay server=203.0.113.53 error=SERVFAIL", "path=underlay server=none",
		"path=tunnel server=192.168.1.1 error=REFUSED", "path=tunnel server=192.168.1.1 error=\"no answer"} {
		if !strings.Contains(out, s) {
			t.Errorf("log without %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "secret") || strings.Contains(out, "nas.home") {
		t.Errorf("the log has a query name:\n%s", out)
	}
}

// TestDNSDiagnosisRepeats: the same failure again within a minute is counted, but not logged each time (a ring of
// 2000 lines would else have only these lines); the next log line has the number of the repeats.
func TestDNSDiagnosisRepeats(t *testing.T) {
	var logs syncBuffer
	d := newDNSDiag()
	d.setLog(slog.New(slog.NewTextHandler(&logs, nil)))
	now := time.Unix(1000, 0)
	d.now = func() time.Time { return now }
	for range 5 {
		d.query("underlay")
		d.failure("underlay", "203.0.113.53", "SERVFAIL")
	}
	if n := strings.Count(logs.String(), "forward failed"); n != 1 {
		t.Fatalf("%d log lines in a minute, want 1:\n%s", n, logs.String())
	}
	now = now.Add(2 * time.Minute)
	d.failure("underlay", "203.0.113.53", "SERVFAIL")
	if !strings.Contains(logs.String(), "repeated=4") {
		t.Fatalf("no count of the repeats:\n%s", logs.String())
	}
	if got := d.snapshot()["underlay"]; got.Failures != 6 || got.Queries != 5 {
		t.Fatalf("counters %+v", got)
	}
}
