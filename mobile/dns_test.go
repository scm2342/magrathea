package mobile

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/overlay/tio"
)

// fakeQueue gives packets to Read and keeps the written packets.
type fakeQueue struct {
	in      chan []tio.Packet
	mu      sync.Mutex
	written [][]byte
	wrote   chan struct{}
}

func newFakeQueue() *fakeQueue {
	return &fakeQueue{in: make(chan []tio.Packet, 4), wrote: make(chan struct{}, 16)}
}

func (q *fakeQueue) Read() ([]tio.Packet, error) { return <-q.in, nil }
func (q *fakeQueue) Write(p []byte) (int, error) {
	q.mu.Lock()
	q.written = append(q.written, append([]byte{}, p...))
	q.mu.Unlock()
	q.wrote <- struct{}{}
	return len(p), nil
}
func (q *fakeQueue) Close() error { return nil }

func (q *fakeQueue) reply(t *testing.T) *dns.Msg {
	t.Helper()
	select {
	case <-q.wrote:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	q.mu.Lock()
	p := q.written[len(q.written)-1]
	q.mu.Unlock()
	// The answer is a valid UDP packet from port 53 of the DNS address.
	r, ok := parseReply(t, p)
	if !ok {
		t.Fatalf("answer is not a UDP packet: %x", p)
	}
	return r
}

// parseReply checks the checksums of an answer packet and unpacks its DNS message.
func parseReply(t *testing.T, p []byte) (*dns.Msg, bool) {
	t.Helper()
	var udp, pseudo []byte
	switch p[0] >> 4 {
	case 4:
		if checksum(p[:20], 0) != 0 {
			t.Error("IPv4 header checksum")
		}
		udp = p[20:]
		pseudo = append(append([]byte{}, p[12:20]...), 0, 17, byte(len(udp)>>8), byte(len(udp)))
	case 6:
		udp = p[40:]
		pseudo = append(append([]byte{}, p[8:40]...), 0, 0, byte(len(udp)>>8), byte(len(udp)), 0, 0, 0, 17)
	default:
		return nil, false
	}
	if checksum(udp, sum(pseudo)) != 0 {
		t.Error("UDP checksum")
	}
	if udp[0] != 0 || udp[1] != 53 {
		t.Errorf("source port %d", int(udp[0])<<8|int(udp[1]))
	}
	m := new(dns.Msg)
	if err := m.Unpack(udp[8:]); err != nil {
		t.Fatal(err)
	}
	return m, true
}

func queryPacket(t *testing.T, src, dst netip.Addr, name string) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(name, dns.TypeA)
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return udpPacket(src, dst, 40000, 53, b)
}

// TestDNSInTUN (plan 28): the core answers the queries to the DNS addresses from the TUN; other packets go to
// Nebula.
func TestDNSInTUN(t *testing.T) {
	r := newResolver()
	lh4, lh6 := netip.MustParseAddr("10.87.0.1"), netip.MustParseAddr("fd12::1")
	r.set(&zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Addresses: []string{"10.87.0.16"},
		Records: []zone.Record{{Name: "nas.home.internal", Type: "A", Value: "10.87.0.20", TTL: 60}}}, []netip.Addr{lh4, lh6})
	var forwarded []string
	r.forward = func(req *dns.Msg, servers []string) *dns.Msg {
		forwarded = append(forwarded, req.Question[0].Name)
		m := new(dns.Msg)
		m.SetReply(req)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
			A: []byte{192, 0, 2, 7}}}
		return m
	}
	fq := newFakeQueue()
	q := &dnsQueue{Queue: fq, r: r}
	phone4, phone6 := netip.MustParseAddr("10.87.0.16"), netip.MustParseAddr("fd12::10")
	other := udpPacket(phone4, netip.MustParseAddr("10.87.0.30"), 40000, 53, []byte("not for the core"))
	ping := []byte{0x45, 0, 0, 20, 0, 0, 0, 0, 64, 1, 0, 0, 10, 87, 0, 16, 10, 87, 0, 1}

	// A query of the zone (IPv4) with a packet for Nebula: Nebula gets the other packets only.
	fq.in <- []tio.Packet{{Bytes: queryPacket(t, phone4, lh4, "nas.home.internal.")}, {Bytes: other}, {Bytes: ping}}
	ps, err := q.Read()
	if err != nil || len(ps) != 2 || string(ps[0].Bytes) != string(other) || string(ps[1].Bytes) != string(ping) {
		t.Fatalf("packets for Nebula: %d %v", len(ps), err)
	}
	m := fq.reply(t)
	if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "10.87.0.20" {
		t.Fatalf("answer %v", m)
	}

	// IPv6, a name outside the zone: forwarded to the DNS of the underlay. The read returns the next packet only.
	r.setUpstream([]string{"192.0.2.53"})
	fq.in <- []tio.Packet{{Bytes: queryPacket(t, phone6, lh6, "example.org.")}}
	fq.in <- []tio.Packet{{Bytes: ping}}
	if ps, err := q.Read(); err != nil || len(ps) != 1 || string(ps[0].Bytes) != string(ping) {
		t.Fatalf("read after a DNS-only batch: %d %v", len(ps), err)
	}
	if m := fq.reply(t); len(m.Answer) != 1 || len(forwarded) != 1 || forwarded[0] != "example.org." {
		t.Fatalf("forwarded %v, answer %v", forwarded, m)
	}

	// Without DNS servers of the underlay: SERVFAIL, nothing forwarded.
	r.setUpstream(nil)
	fq.in <- []tio.Packet{{Bytes: queryPacket(t, phone4, lh4, "example.org.")}, {Bytes: ping}}
	if _, err := q.Read(); err != nil {
		t.Fatal(err)
	}
	if m := fq.reply(t); m.Rcode != dns.RcodeServerFailure || len(forwarded) != 1 {
		t.Fatalf("rcode %d, forwarded %v", m.Rcode, forwarded)
	}
}

func TestParseQueryRejects(t *testing.T) {
	lh := netip.MustParseAddr("10.87.0.1")
	good := udpPacket(netip.MustParseAddr("10.87.0.16"), lh, 40000, 53, []byte{1, 2, 3})
	if q, ok := parseQuery(good); !ok || q.dst != lh || q.srcPort != 40000 || string(q.payload) != "\x01\x02\x03" {
		t.Fatalf("good packet: %v %v", q, ok)
	}
	frag := append([]byte{}, good...)
	frag[6] = 0x20 // more fragments
	short := good[:25]
	port := udpPacket(netip.MustParseAddr("10.87.0.16"), lh, 40000, 54, []byte{1})
	for name, p := range map[string][]byte{"fragment": frag, "short": short, "port": port, "empty": nil} {
		if _, ok := parseQuery(p); ok {
			t.Errorf("%s accepted", name)
		}
	}
}
