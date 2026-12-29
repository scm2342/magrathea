package mobile

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/scm2342/magrathea/internal/zone"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/overlay/tio"
)

// The DNS of the app (plan 28): an app can not bind port 53, and Android sends all queries to the DNS servers of
// the VpnService. Thus, the VpnService gets the overlay addresses of the server nodes as DNS servers, and the core
// takes the UDP queries to them from the TUN before Nebula: the names of the zone from dns.json (also without a
// tunnel to a node), the mode full to the servers of the admin, other names to the DNS servers of the underlay
// network (the app is outside the VPN, so its own sockets use the underlay).

// resolver answers the queries from the TUN.
type resolver struct {
	stub     *zone.Stub
	mu       sync.RWMutex
	zone     string
	full     []string     // the mode full: the DNS servers of the admin (plans/24)
	addrs    []netip.Addr // the addresses that the core answers for
	upstream []string     // the DNS servers of the underlay network (from the app)
	tunnel   func(netip.Addr) bool
	forward  func(req *dns.Msg, servers []string) *dns.Msg
	diag     *dnsDiag // the counters and the failures of the paths (question 535)
	// observe gets each query of the paths underlay and tunnel during a local diagnostic capture (plan 75); the stub
	// gives the queries of the zone itself. nil: none.
	observe atomic.Pointer[func(zone.Query)]
}

// setObserver sets the function that gets each query of all paths (nil: none).
func (r *resolver) setObserver(f func(zone.Query)) {
	r.stub.SetObserver(f)
	if f == nil {
		r.observe.Store(nil)
		return
	}
	r.observe.Store(&f)
}

// observed gives a query of the path underlay or tunnel to the observer.
func (r *resolver) observed(req, m *dns.Msg, path string, d time.Duration) {
	if f := r.observe.Load(); f != nil {
		(*f)(zone.NewQuery(req, m, path, d))
	}
}

func newResolver() *resolver {
	return &resolver{stub: zone.NewStub(), tunnel: func(netip.Addr) bool { return false },
		forward: func(req *dns.Msg, servers []string) *dns.Msg { return zone.Forward(req, servers, true) },
		diag:    newDNSDiag()}
}

// set gives the resolver the zone view, the addresses of the DNS servers of the VpnService, and the routes of the
// VPN (tunnel: the address goes into the tunnel).
func (r *resolver) set(f *zone.File, addrs []netip.Addr, tunnel func(netip.Addr) bool) {
	r.stub.Set(f)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addrs, r.zone, r.full = addrs, "", nil
	if tunnel != nil {
		r.tunnel = tunnel
	}
	if f.Active() {
		r.zone = f.Zone
		if f.Mode == zone.ModeFull {
			r.full = slices.Clone(f.Servers)
		}
	}
}

// route is the way of a query outside the zone: through Nebula to a server in the tunnel (same IP version as the
// query), or through the sockets of the app (the underlay) to the servers outside the tunnel. A server in the
// tunnel never gets a query on the underlay (no DNS leak past the exit node).
func (r *resolver) route(name string, v4 bool) (local bool, tunnelTo netip.Addr, underlay []string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.zone != "" && (name == r.zone || strings.HasSuffix(name, "."+r.zone)) {
		return true, netip.Addr{}, nil
	}
	servers := r.upstream
	if len(r.full) > 0 {
		servers = r.full
	}
	for _, s := range servers {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if !r.tunnel(a) {
			underlay = append(underlay, a.String())
		} else if !tunnelTo.IsValid() && a.Is4() == v4 {
			tunnelTo = a
		}
	}
	return false, tunnelTo, underlay
}

func (r *resolver) setUpstream(servers []string) {
	r.mu.Lock()
	r.upstream = servers
	r.mu.Unlock()
}

// upstreamServers returns the DNS servers of the underlay network (from the app).
func (r *resolver) upstreamServers() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.upstream)
}

func (r *resolver) intercepts(a netip.Addr) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Contains(r.addrs, a)
}

// resolve answers one DNS message: the zone from the stub, other names from the underlay servers (servers outside
// the tunnel), or SERVFAIL without one.
// The diagnosis counts the query on its path and logs a failure, without the name.
func (r *resolver) resolve(req *dns.Msg, underlay []string, local bool) *dns.Msg {
	if local || len(req.Question) != 1 {
		r.diag.query(pathZone)
		w := &msgWriter{}
		r.stub.ServeDNS(w, req)
		if reason := failed(w.m); reason != "" {
			r.diag.failure(pathZone, "core", reason)
		}
		return w.m
	}
	r.diag.query(pathUnderlay)
	if len(underlay) == 0 {
		r.diag.failure(pathUnderlay, serverList(nil), "no DNS server outside the tunnel")
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		r.observed(req, m, pathUnderlay, 0)
		return m
	}
	start := time.Now()
	m := r.forward(req, underlay)
	r.observed(req, m, pathUnderlay, time.Since(start))
	if reason := failed(m); reason != "" {
		r.diag.failure(pathUnderlay, serverList(underlay), reason)
	}
	return m
}

func questionName(req *dns.Msg) string {
	if len(req.Question) != 1 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(req.Question[0].Name, "."))
}

// msgWriter is the dns.ResponseWriter of one query from the TUN. The query comes from an app of this device, so the
// source is loopback: the stub answers only loopback and the overlay networks (S-265).
type msgWriter struct{ m *dns.Msg }

func (w *msgWriter) LocalAddr() net.Addr         { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53} }
func (w *msgWriter) RemoteAddr() net.Addr        { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (w *msgWriter) WriteMsg(m *dns.Msg) error   { w.m = m; return nil }
func (w *msgWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *msgWriter) Close() error                { return nil }
func (w *msgWriter) TsigStatus() error           { return nil }
func (w *msgWriter) TsigTimersOnly(bool)         {}
func (w *msgWriter) Hijack()                     {}

// dnsDevice is the TUN with the DNS of the core.
type dnsDevice struct {
	overlay.Device
	r *resolver
}

func (d *dnsDevice) Queues(n int) ([]tio.Queue, error) {
	qs, err := d.Device.Queues(n)
	for i, q := range qs {
		qs[i] = newDNSQueue(q, d.r)
	}
	return qs, err
}

// dnsQueue takes the DNS queries out of the packets that the TUN gives Nebula. A query to a server in the tunnel
// goes to Nebula with the address of that server; its answer gets the address of the DNS server of the VpnService
// back (nat).
type dnsQueue struct {
	tio.Queue
	r       *resolver
	mu      sync.Mutex
	nat     map[natKey]natEntry
	answers chan struct{} // the answers of the core in progress (maxAnswers)
}

// natKey is a query through the tunnel: the server, the port and the address of the client, the DNS ID.
type natKey struct {
	server, client netip.Addr
	port, id       uint16
}

type natEntry struct {
	orig netip.Addr // the DNS server of the VpnService that the client asked
	at   time.Time
	req  *dns.Msg // the query, for the observer of a capture; nil: no capture ran
}

// natTimeout: an entry without an answer goes away after this time.
const natTimeout = 30 * time.Second

// The limits of the core (S-323): the NAT entries and the answers in progress. Over a limit the core drops the query;
// the client asks again.
const (
	maxNAT     = 1024
	maxAnswers = 64
)

func newDNSQueue(q tio.Queue, r *resolver) *dnsQueue {
	return &dnsQueue{Queue: q, r: r, nat: map[natKey]natEntry{}, answers: make(chan struct{}, maxAnswers)}
}

func (q *dnsQueue) Read() ([]tio.Packet, error) {
	for {
		ps, err := q.Queue.Read()
		if err != nil {
			return ps, err
		}
		var out []tio.Packet
		taken := false
		for i, p := range ps {
			if !p.GSO.IsSuperpacket() {
				if qr, ok := parseQuery(p.Bytes); ok && q.r.intercepts(qr.dst) {
					if !taken {
						out, taken = append(out, ps[:i]...), true
					}
					if fwd, ok := q.take(qr); ok {
						out = append(out, tio.Packet{Bytes: fwd})
					}
					continue
				}
			}
			if taken {
				out = append(out, p)
			}
		}
		if !taken {
			return ps, nil
		}
		if len(out) > 0 {
			return out, nil
		}
	}
}

// take handles one query: the packet for Nebula when the query goes through the tunnel, else the core answers.
func (q *dnsQueue) take(qr query) ([]byte, bool) {
	req := new(dns.Msg)
	if err := req.Unpack(qr.payload); err != nil {
		return nil, false
	}
	local, to, underlay := q.r.route(questionName(req), qr.src.Is4())
	if !local && to.IsValid() {
		now := time.Now()
		q.expire(now)
		q.r.diag.query(pathTunnel)
		q.mu.Lock()
		k := natKey{server: to, client: qr.src, port: qr.srcPort, id: req.Id}
		if _, ok := q.nat[k]; !ok && len(q.nat) >= maxNAT {
			q.mu.Unlock()
			q.r.diag.failure(pathTunnel, to.String(), "too many queries without an answer")
			return nil, false
		}
		e := natEntry{orig: qr.dst, at: now}
		if q.r.observe.Load() != nil {
			e.req = req
		}
		q.nat[k] = e
		q.mu.Unlock()
		return udpPacket(qr.src, to, qr.srcPort, 53, qr.payload), true
	}
	select {
	case q.answers <- struct{}{}:
	default:
		return nil, false
	}
	go func() {
		defer func() { <-q.answers }()
		q.answer(qr, req, underlay, local)
	}()
	return nil, false
}

// expire removes the NAT entries without an answer after natTimeout: a failure of the path tunnel.
func (q *dnsQueue) expire(now time.Time) {
	var lost []netip.Addr
	q.mu.Lock()
	var reqs []natEntry
	for k, e := range q.nat {
		if now.Sub(e.at) > natTimeout {
			delete(q.nat, k)
			lost = append(lost, k.server)
			if e.req != nil {
				reqs = append(reqs, e)
			}
		}
	}
	q.mu.Unlock()
	for _, e := range reqs {
		q.r.observed(e.req, nil, pathTunnel, now.Sub(e.at))
	}
	for _, s := range lost {
		q.r.diag.failure(pathTunnel, s.String(), "no answer in "+natTimeout.String())
	}
}

// Write gives the TUN the packets of Nebula; an answer to a query through the tunnel gets the address of the DNS
// server of the VpnService.
func (q *dnsQueue) Write(p []byte) (int, error) {
	if a, ok := parseAnswer(p); ok {
		k := natKey{server: a.src, client: a.dst, port: a.dstPort}
		if len(a.payload) >= 2 {
			k.id = uint16(a.payload[0])<<8 | uint16(a.payload[1])
		}
		q.mu.Lock()
		e, found := q.nat[k]
		delete(q.nat, k)
		q.mu.Unlock()
		if found {
			if reason := rcodeOf(a.payload); reason != "" {
				q.r.diag.failure(pathTunnel, a.src.String(), reason)
			}
			if e.req != nil {
				m := new(dns.Msg)
				if m.Unpack(a.payload) != nil {
					m = nil
				}
				q.r.observed(e.req, m, pathTunnel, time.Since(e.at))
			}
			if _, err := q.Queue.Write(udpPacket(e.orig, a.dst, 53, a.dstPort, a.payload)); err != nil {
				return 0, err
			}
			return len(p), nil
		}
	}
	return q.Queue.Write(p)
}

func (q *dnsQueue) answer(qr query, req *dns.Msg, underlay []string, local bool) {
	m := q.r.resolve(req, underlay, local)
	if m == nil {
		return
	}
	size := dns.MinMsgSize
	if o := req.IsEdns0(); o != nil {
		size = int(o.UDPSize())
	}
	m.Truncate(size)
	b, err := m.Pack()
	if err != nil {
		return
	}
	_, _ = q.Queue.Write(udpPacket(qr.dst, qr.src, 53, qr.srcPort, b))
}

// query is a UDP packet to port 53 from the TUN.
type query struct {
	src, dst netip.Addr
	srcPort  uint16
	payload  []byte // a copy (the packet of the queue is borrowed)
}

// parseQuery parses an IPv4 or IPv6 UDP packet to port 53 (IPv6 without extension headers; IPv4 without
// fragments).
func parseQuery(b []byte) (query, bool) { return parseUDP(b, true) }

// answer is a UDP packet from port 53 (from Nebula).
type answer struct {
	src, dst netip.Addr
	dstPort  uint16
	payload  []byte
}

func parseAnswer(b []byte) (answer, bool) {
	q, ok := parseUDP(b, false)
	return answer{src: q.src, dst: q.dst, dstPort: q.srcPort, payload: q.payload}, ok
}

// parseUDP parses a UDP packet to port 53 (toServer) or from port 53. For an answer, srcPort of the result is the
// port of the client (the destination port).
func parseUDP(b []byte, toServer bool) (query, bool) {
	if len(b) < 1 {
		return query{}, false
	}
	var src, dst netip.Addr
	var udp []byte
	switch b[0] >> 4 {
	case 4:
		ihl := int(b[0]&0x0f) * 4
		if len(b) < 20 || ihl < 20 || len(b) < ihl+8 || b[9] != 17 {
			return query{}, false
		}
		if binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 { // more fragments, or an offset
			return query{}, false
		}
		total := int(binary.BigEndian.Uint16(b[2:4]))
		if total < ihl+8 || total > len(b) {
			return query{}, false
		}
		src, dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		udp = b[ihl:total]
	case 6:
		if len(b) < 48 || b[6] != 17 {
			return query{}, false
		}
		plen := int(binary.BigEndian.Uint16(b[4:6]))
		if plen < 8 || 40+plen > len(b) {
			return query{}, false
		}
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		udp = b[40 : 40+plen]
	default:
		return query{}, false
	}
	server, client := udp[2:4], udp[0:2]
	if !toServer {
		server, client = udp[0:2], udp[2:4]
	}
	if binary.BigEndian.Uint16(server) != 53 {
		return query{}, false
	}
	ulen := int(binary.BigEndian.Uint16(udp[4:6]))
	if ulen < 8 || ulen > len(udp) {
		return query{}, false
	}
	return query{src: src, dst: dst, srcPort: binary.BigEndian.Uint16(client),
		payload: slices.Clone(udp[8:ulen])}, true
}

// udpPacket makes an IPv4 or IPv6 UDP packet with the checksums.
func udpPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	var pseudo []byte
	var hdr []byte
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		hdr = make([]byte, 20)
		hdr[0], hdr[8], hdr[9] = 0x45, 64, 17
		binary.BigEndian.PutUint16(hdr[2:4], uint16(20+len(udp)))
		copy(hdr[12:16], s[:])
		copy(hdr[16:20], d[:])
		binary.BigEndian.PutUint16(hdr[10:12], checksum(hdr, 0))
		pseudo = append(append(append([]byte{}, s[:]...), d[:]...), 0, 17, byte(len(udp)>>8), byte(len(udp)))
	} else {
		s, d := src.As16(), dst.As16()
		hdr = make([]byte, 40)
		hdr[0], hdr[6], hdr[7] = 0x60, 17, 64
		binary.BigEndian.PutUint16(hdr[4:6], uint16(len(udp)))
		copy(hdr[8:24], s[:])
		copy(hdr[24:40], d[:])
		pseudo = append(append(append([]byte{}, s[:]...), d[:]...), 0, 0, byte(len(udp)>>8), byte(len(udp)), 0, 0, 0, 17)
	}
	c := checksum(udp, sum(pseudo))
	if c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:8], c)
	return append(hdr, udp...)
}

func sum(b []byte) uint32 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	return s
}

func checksum(b []byte, initial uint32) uint16 {
	s := initial + sum(b)
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}
