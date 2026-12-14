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
		Records: []zone.Record{{Name: "nas.home.internal", Type: "A", Value: "10.87.0.20", TTL: 60}}}, []netip.Addr{lh4, lh6}, nil)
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
	q := newDNSQueue(fq, r)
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

// TestDNSThroughTunnel (plan 28): with the full tunnel, a query to a DNS server in the tunnel goes through Nebula
// (no DNS leak past the exit node); the answer gets the address of the DNS server of the VpnService back. A server
// in the local network stays on the underlay.
func TestDNSThroughTunnel(t *testing.T) {
	v := &vpnSettings{Routes: []string{"10.87.0.0/16", "0.0.0.0/0", "::/0"}, Excluded: []string{"10.0.0.0/8", "192.168.0.0/16"}}
	for addr, want := range map[string]bool{"10.87.0.1": true, "10.1.2.3": false, "192.168.1.1": false, "8.8.8.8": true} {
		if got := v.inTunnel(netip.MustParseAddr(addr)); got != want {
			t.Errorf("inTunnel(%s) = %v", addr, got)
		}
	}
	if (&vpnSettings{Routes: []string{"10.87.0.0/16"}}).inTunnel(netip.MustParseAddr("8.8.8.8")) {
		t.Error("8.8.8.8 in the tunnel without the full tunnel")
	}

	r := newResolver()
	lh := netip.MustParseAddr("10.87.0.1")
	r.set(&zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Addresses: []string{"10.87.0.16"}}, []netip.Addr{lh}, v.inTunnel)
	var underlay [][]string
	r.forward = func(req *dns.Msg, servers []string) *dns.Msg {
		underlay = append(underlay, servers)
		m := new(dns.Msg)
		m.SetReply(req)
		return m
	}
	fq := newFakeQueue()
	q := newDNSQueue(fq, r)
	phone, google := netip.MustParseAddr("10.87.0.16"), netip.MustParseAddr("8.8.8.8")

	// A public server: through Nebula.
	r.setUpstream([]string{"192.168.1.1", "8.8.8.8"})
	fq.in <- []tio.Packet{{Bytes: queryPacket(t, phone, lh, "example.org.")}}
	ps, err := q.Read()
	if err != nil || len(ps) != 1 {
		t.Fatalf("read: %d %v", len(ps), err)
	}
	fwd, ok := parseQuery(ps[0].Bytes)
	if !ok || fwd.dst != google || fwd.src != phone || fwd.srcPort != 40000 {
		t.Fatalf("packet for Nebula: %+v %v", fwd, ok)
	}
	req := new(dns.Msg)
	if err := req.Unpack(fwd.payload); err != nil {
		t.Fatal(err)
	}
	// The answer from Nebula: the client sees the address of the DNS server of the VpnService.
	resp := new(dns.Msg)
	resp.SetReply(req)
	b, _ := resp.Pack()
	if _, err := q.Write(udpPacket(google, phone, 53, 40000, b)); err != nil {
		t.Fatal(err)
	}
	fq.mu.Lock()
	got := fq.written[len(fq.written)-1]
	fq.mu.Unlock()
	if a, ok := parseAnswer(got); !ok || a.src != lh || a.dstPort != 40000 {
		t.Fatalf("answer to the client: %+v %v", a, ok)
	}
	if len(underlay) != 0 {
		t.Fatalf("a query on the underlay: %v", underlay)
	}
	// A second answer (no entry now) and other packets of Nebula: unchanged.
	again := udpPacket(google, phone, 53, 40000, b)
	if _, err := q.Write(again); err != nil {
		t.Fatal(err)
	}
	fq.mu.Lock()
	got = fq.written[len(fq.written)-1]
	fq.mu.Unlock()
	if string(got) != string(again) {
		t.Fatal("a packet without a NAT entry changed")
	}

	// Only a server in the local network: the underlay.
	for len(fq.wrote) > 0 { // the signals of the two writes above
		<-fq.wrote
	}
	r.setUpstream([]string{"192.168.1.1"})
	fq.in <- []tio.Packet{{Bytes: queryPacket(t, phone, lh, "example.org.")}, {Bytes: again}}
	if _, err := q.Read(); err != nil {
		t.Fatal(err)
	}
	fq.reply(t)
	if len(underlay) != 1 || len(underlay[0]) != 1 || underlay[0][0] != "192.168.1.1" {
		t.Fatalf("underlay %v", underlay)
	}
}

// TestS265DNSInTUNWithNetworks (SR-2026-12-12): the zone file of the agent has the overlay networks, and the stub
// answers only loopback and them. The core answers a query of the TUN in-process: its writer is the device itself
// (loopback). Before the fix the writer had no address, the stub gave no answer, and no zone name resolved on Android
// (the check android-emulator).
func TestS265DNSInTUNWithNetworks(t *testing.T) {
	r := newResolver()
	r.set(&zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Addresses: []string{"10.87.0.16"},
		Networks: []string{"10.87.0.0/16", "fd12::/64"},
		Records:  []zone.Record{{Name: "nas.home.internal", Type: "A", Value: "10.87.0.20", TTL: 60}}},
		[]netip.Addr{netip.MustParseAddr("10.87.0.1")}, nil)
	q := new(dns.Msg)
	q.SetQuestion("nas.home.internal.", dns.TypeA)
	m := r.resolve(q, nil, true)
	if m == nil || len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "10.87.0.20" {
		t.Fatalf("answer %v", m)
	}
}

// TestS323Bounds (S-323, SR-2026-12-14): an app that sends many queries does not grow the NAT table without a limit
// and does not start a goroutine for each query: over the limits the core drops the query (the client asks again).
func TestS323Bounds(t *testing.T) {
	v := &vpnSettings{Routes: []string{"10.87.0.0/16", "0.0.0.0/0"}, Excluded: []string{"192.168.0.0/16"}}
	r := newResolver()
	lh := netip.MustParseAddr("10.87.0.1")
	r.set(&zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Addresses: []string{"10.87.0.16"}}, []netip.Addr{lh}, v.inTunnel)
	release := make(chan struct{})
	var mu sync.Mutex
	running, most := 0, 0
	r.forward = func(req *dns.Msg, _ []string) *dns.Msg {
		mu.Lock()
		running++
		most = max(most, running)
		mu.Unlock()
		<-release
		mu.Lock()
		running--
		mu.Unlock()
		return nil
	}
	q := newDNSQueue(newFakeQueue(), r)
	phone := netip.MustParseAddr("10.87.0.16")
	qr, ok := parseQuery(queryPacket(t, phone, lh, "example.org."))
	if !ok {
		t.Fatal("query")
	}
	r.setUpstream([]string{"8.8.8.8"}) // through the tunnel: NAT entries
	for i := range 3 * maxNAT {
		qr.srcPort, qr.payload[0], qr.payload[1] = uint16(1024+i), byte(i>>8), byte(i)
		q.take(qr)
	}
	q.mu.Lock()
	n := len(q.nat)
	q.mu.Unlock()
	if n > maxNAT {
		t.Errorf("%d NAT entries, limit %d", n, maxNAT)
	}
	r.setUpstream([]string{"192.168.1.1"}) // the underlay: answers of the core
	for range 2 * maxAnswers {
		q.take(qr)
	}
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	got := most
	mu.Unlock()
	close(release)
	if got > maxAnswers {
		t.Errorf("%d answers at the same time, limit %d", got, maxAnswers)
	}
}
