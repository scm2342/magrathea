package mobile

import (
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"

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
	addrs    []netip.Addr // the addresses that the core answers for
	upstream []string     // the DNS servers of the underlay network (from the app)
	forward  func(req *dns.Msg, servers []string) *dns.Msg
}

func newResolver() *resolver {
	return &resolver{stub: zone.NewStub(), forward: func(req *dns.Msg, servers []string) *dns.Msg {
		return zone.Forward(req, servers, true)
	}}
}

// set gives the resolver the zone view and the addresses of the DNS servers of the VpnService.
func (r *resolver) set(f *zone.File, addrs []netip.Addr) {
	r.stub.Set(f)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addrs, r.zone = addrs, ""
	if f.Active() {
		r.zone = f.Zone
	}
}

func (r *resolver) setUpstream(servers []string) {
	r.mu.Lock()
	r.upstream = servers
	r.mu.Unlock()
}

func (r *resolver) intercepts(a netip.Addr) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Contains(r.addrs, a)
}

// resolve answers one DNS message.
func (r *resolver) resolve(req *dns.Msg) *dns.Msg {
	w := &msgWriter{}
	r.stub.ServeDNS(w, req)
	m := w.m
	r.mu.RLock()
	z, up := r.zone, r.upstream
	r.mu.RUnlock()
	if m != nil && m.Rcode == dns.RcodeRefused && len(req.Question) == 1 {
		name := strings.ToLower(strings.TrimSuffix(req.Question[0].Name, "."))
		if z == "" || (name != z && !strings.HasSuffix(name, "."+z)) {
			if len(up) == 0 {
				m = new(dns.Msg)
				m.SetRcode(req, dns.RcodeServerFailure)
				return m
			}
			return r.forward(req, up)
		}
	}
	return m
}

// msgWriter is the dns.ResponseWriter of one query from the TUN.
type msgWriter struct{ m *dns.Msg }

func (w *msgWriter) LocalAddr() net.Addr         { return &net.UDPAddr{} }
func (w *msgWriter) RemoteAddr() net.Addr        { return &net.UDPAddr{} }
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
		qs[i] = &dnsQueue{Queue: q, r: d.r}
	}
	return qs, err
}

// dnsQueue takes the DNS queries out of the packets that the TUN gives Nebula.
type dnsQueue struct {
	tio.Queue
	r *resolver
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
					go q.answer(qr)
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

func (q *dnsQueue) answer(qr query) {
	req := new(dns.Msg)
	if err := req.Unpack(qr.payload); err != nil {
		return
	}
	m := q.r.resolve(req)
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
	_, _ = q.Write(udpPacket(qr.dst, qr.src, 53, qr.srcPort, b))
}

// query is a UDP packet to port 53 from the TUN.
type query struct {
	src, dst netip.Addr
	srcPort  uint16
	payload  []byte // a copy (the packet of the queue is borrowed)
}

// parseQuery parses an IPv4 or IPv6 UDP packet to port 53 (IPv6 without extension headers; IPv4 without
// fragments).
func parseQuery(b []byte) (query, bool) {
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
	if binary.BigEndian.Uint16(udp[2:4]) != 53 {
		return query{}, false
	}
	ulen := int(binary.BigEndian.Uint16(udp[4:6]))
	if ulen < 8 || ulen > len(udp) {
		return query{}, false
	}
	return query{src: src, dst: dst, srcPort: binary.BigEndian.Uint16(udp[0:2]),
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
