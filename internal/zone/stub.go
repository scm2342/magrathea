package zone

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Stub is the stub resolver of the agent (plans/21, question 87): it answers the overlay zone from the zone view,
// authoritatively. A name outside the zone gets REFUSED (systemd-resolved sends only the zone in the mode split).
type Stub struct {
	mu      sync.RWMutex
	zone    string
	forward []string            // the mode full: the DNS servers for the names outside the zone (plans/24)
	allow   []netip.Prefix      // the overlay networks (S-265); empty: each source
	dev     string              // the Nebula interface: on Linux the UDP socket takes only its packets (S-291)
	names   map[string][]Record // by lower-case name
	servers map[string][]*dns.Server
	listen  []string // the addresses that serve
	err     error    // the last error of a listener
	// observe gets each answered query (the local diagnostic capture, plan 75); nil: none.
	observe atomic.Pointer[func(Query)]
}

// Query is one answered query for an observer (plan 75): the name, the type, the path (zone, forward or refused),
// the result and the time until the answer.
type Query struct {
	Name     string        `json:"name"`
	Type     string        `json:"type"`
	Path     string        `json:"path"`
	Rcode    string        `json:"rcode"`
	Answers  int           `json:"answers"`
	Duration time.Duration `json:"-"`
	Ms       float64       `json:"ms"`
}

// SetObserver sets the function that gets each answered query (nil: none).
func (s *Stub) SetObserver(f func(Query)) {
	if f == nil {
		s.observe.Store(nil)
		return
	}
	s.observe.Store(&f)
}

// NewStub returns a stub without a zone.
func NewStub() *Stub { return &Stub{names: map[string][]Record{}, servers: map[string][]*dns.Server{}} }

// Set replaces the zone view. A nil file or the mode off empties it.
func (s *Stub) Set(f *File) {
	names := map[string][]Record{}
	zone := ""
	var forward []string
	var allow []netip.Prefix
	dev := ""
	if f.Active() {
		zone, dev = f.Zone, f.Dev
		for _, n := range f.Networks {
			if p, err := netip.ParsePrefix(n); err == nil {
				allow = append(allow, p.Masked())
			}
		}
		names = index(zone, f.Records)
		if f.Mode == ModeFull {
			forward = slices.Clone(f.Servers)
		}
	}
	s.mu.Lock()
	s.zone, s.names, s.forward, s.allow, s.dev = zone, names, forward, allow, dev
	s.mu.Unlock()
}

// Status returns the zone, the number of names, the addresses that serve, and the last error of a listener.
func (s *Stub) Status() (zone string, names int, listen []string, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, recs := range s.names {
		if len(recs) > 0 { // not an empty non-terminal
			n++
		}
	}
	return s.zone, n, slices.Clone(s.listen), s.err
}

// Sync makes the stub serve on exactly these addresses (UDP and TCP, port). An address that does not bind yet
// (for example, Nebula did not make the interface) returns an error; the caller tries again later.
func (s *Stub) Sync(addrs []string, port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, a := range addrs {
		want[net.JoinHostPort(a, strconv.Itoa(port))] = true
	}
	for addr, srvs := range s.servers {
		if !want[addr] {
			for _, srv := range srvs {
				_ = srv.Shutdown()
			}
			delete(s.servers, addr)
		}
	}
	var errs []error
	for addr := range want {
		if s.servers[addr] != nil {
			continue
		}
		srvs, err := s.listenOn(addr)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		s.servers[addr] = srvs
	}
	s.listen = s.listen[:0]
	for addr := range s.servers {
		s.listen = append(s.listen, addr)
	}
	slices.Sort(s.listen)
	s.err = errors.Join(errs...)
	return s.err
}

func (s *Stub) listenOn(addr string) ([]*dns.Server, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	// S-291: on Linux only the packets of the Nebula interface and of loopback. TCP needs no filter: the answer to a
	// spoofed source goes through Nebula, so the handshake does not complete.
	in, err := ingressConn(pc, s.devName)
	if err != nil {
		pc.Close()
		return nil, err
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return nil, err
	}
	// ingressConn (boundConn) hides the *net.UDPConn from the DNS library: else it sets IPV6_RECVPKTINFO and IP_PKTINFO
	// for the destination of each packet. The socket has one address, so the replies have the right source without
	// them, and pledge of the agent on OpenBSD does not permit IPV6_RECVPKTINFO (the agent ends with SIGABRT; plan 57
	// step k). Only the Linux filter sets the option, for the interface of each packet.
	udp := &dns.Server{PacketConn: in, Handler: s}
	tcp := &dns.Server{Listener: l, Handler: s, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	return []*dns.Server{udp, tcp}, nil
}

// devName is the Nebula interface of the zone file; empty: no filter (ingressConn).
func (s *Stub) devName() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dev
}

// Close stops all listeners.
func (s *Stub) Close() { _ = s.Sync(nil, 0) }

// Run serves until ctx ends: it reads the file with load every interval or after a signal on changed, and keeps
// the listeners on its addresses. logErr gets each new error, logListen each new list of addresses that serve.
func (s *Stub) Run(ctx context.Context, load func() *File, port int, interval time.Duration, changed <-chan struct{},
	logErr func(error), logListen func([]string)) {
	defer s.Close()
	var last, lastListen string
	for {
		f := load()
		s.Set(f)
		var addrs []string
		if f.Active() {
			addrs = f.Addresses
		}
		msg := ""
		if err := s.Sync(addrs, port); err != nil {
			msg = err.Error()
		}
		if msg != last && msg != "" {
			logErr(errors.New(msg))
		}
		last = msg
		if _, _, listen, _ := s.Status(); strings.Join(listen, " ") != lastListen {
			lastListen = strings.Join(listen, " ")
			logListen(listen)
		}
		select {
		case <-ctx.Done():
			return
		case <-changed:
		case <-time.After(interval):
		}
	}
}

// The times of Forward (the owner, 2026-12-10: on a tunnel with packet loss, one lost packet cost 2 s, and two lost
// packets gave SERVFAIL): a server gets the query again after forwardRetry; the next server starts forwardStagger
// after the one before it; the first answer wins; after forwardBudget: SERVFAIL.
const (
	forwardRetry   = 700 * time.Millisecond
	forwardStagger = 300 * time.Millisecond
	forwardBudget  = 3 * time.Second
)

// maxForwards is the number of forwarded queries at the same time (S-323): each one has goroutines and sockets for up
// to forwardBudget. Over it, a query gets SERVFAIL at once.
const maxForwards = 256

var forwardSlots = make(chan struct{}, maxForwards)

// Forward sends the query to the servers (UDP; TCP when the answer is truncated, or when the client used TCP), and
// returns the first answer, or SERVFAIL. The first server starts at once and the others a little later, so the first
// server answers when it can; a server that did not answer gets the query again. SERVFAIL or REFUSED of a server
// comes only when no other server gives a better answer. At most maxForwards queries at the same time.
func Forward(req *dns.Msg, servers []string, udp bool) *dns.Msg {
	select {
	case forwardSlots <- struct{}{}:
		defer func() { <-forwardSlots }()
	default:
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		return m
	}
	ctx, cancel := context.WithTimeout(context.Background(), forwardBudget)
	defer cancel()
	answers := make(chan *dns.Msg, len(servers))
	for i, srv := range servers {
		addr := srv
		if _, _, err := net.SplitHostPort(srv); err != nil {
			addr = net.JoinHostPort(srv, "53") // an address without a port (tests give one)
		}
		go func(delay time.Duration) {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			for ctx.Err() == nil {
				next := time.Now().Add(forwardRetry)
				if r := exchange(ctx, req, addr, udp, forwardRetry); r != nil {
					answers <- r
					return
				}
				select { // a fast error (for example ICMP unreachable) waits for the next try
				case <-ctx.Done():
					return
				case <-time.After(time.Until(next)):
				}
			}
		}(time.Duration(i) * forwardStagger)
	}
	// S-257 (SR-2026-12-10): SERVFAIL or REFUSED of one server waits for a better answer of the others; it comes only
	// when no server gives a better one.
	var fallback *dns.Msg
	for n := 0; n < len(servers); n++ {
		select {
		case r := <-answers:
			if r.Rcode != dns.RcodeServerFailure && r.Rcode != dns.RcodeRefused {
				return r
			}
			if fallback == nil {
				fallback = r
			}
		case <-ctx.Done():
			n = len(servers)
		}
	}
	if fallback != nil {
		return fallback
	}
	m := new(dns.Msg)
	m.SetRcode(req, dns.RcodeServerFailure)
	return m
}

// exchange is one try at one server: UDP, then TCP for a truncated answer (or TCP when the client used it).
func exchange(ctx context.Context, req *dns.Msg, addr string, udp bool, timeout time.Duration) *dns.Msg {
	c := &dns.Client{Net: "udp", Timeout: timeout}
	if !udp {
		c.Net, c.Timeout = "tcp", forwardBudget
	}
	r, _, err := c.ExchangeContext(ctx, req, addr)
	if err == nil && r.Truncated && udp {
		c.Net, c.Timeout = "tcp", forwardBudget
		if rt, _, err2 := c.ExchangeContext(ctx, req, addr); err2 == nil {
			r = rt
		}
	}
	if err != nil || r == nil {
		return nil
	}
	return r
}

// maxCNAME is the length limit of a CNAME chain in the zone.
const maxCNAME = 8

// allowed reports whether the stub answers a query from addr (S-265, SR-2026-12-12): loopback, or the overlay
// networks of the certificate. The stub binds to the overlay address, but Linux also delivers a packet for it that
// arrives on another interface (the weak host model): a host of the local network must not get the zone view or the
// DNS servers of the mode full. An answer to an overlay address goes through Nebula, so a spoofed source gets nothing.
func (s *Stub) allowed(addr net.Addr) bool {
	s.mu.RLock()
	allow := s.allow
	s.mu.RUnlock()
	if len(allow) == 0 {
		return true
	}
	var ip netip.Addr
	switch a := addr.(type) {
	case *net.UDPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
	case *net.TCPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, p := range allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// ServeDNS answers one query.
func (s *Stub) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if !s.allowed(w.RemoteAddr()) {
		return // no answer: the source is not in the overlay (S-265)
	}
	s.mu.RLock()
	zone, names, forward := s.zone, s.names, s.forward
	s.mu.RUnlock()
	_, udp := w.RemoteAddr().(*net.UDPAddr)
	start := time.Now()
	m := respond(req, zone, names, forward, udp)
	if f := s.observe.Load(); f != nil {
		(*f)(queryOf(req, m, zone, len(forward) > 0, time.Since(start)))
	}
	truncateUDP(w, req, m) // S-291: Forward takes a truncated answer again over TCP
	_ = w.WriteMsg(m)
}

// NewQuery describes a query on path for an observer (the Android core: the paths underlay and tunnel). m nil: no
// answer (the rcode "none").
func NewQuery(req, m *dns.Msg, path string, d time.Duration) Query {
	q := Query{Path: path, Rcode: "none", Duration: d, Ms: float64(d.Microseconds()) / 1000}
	if m != nil {
		q.Rcode, q.Answers = dns.RcodeToString[m.Rcode], len(m.Answer)
	}
	if req != nil && len(req.Question) == 1 {
		q.Name = strings.ToLower(strings.TrimSuffix(req.Question[0].Name, "."))
		q.Type = dns.TypeToString[req.Question[0].Qtype]
	}
	return q
}

// queryOf describes an answered query for an observer.
func queryOf(req, m *dns.Msg, zone string, forward bool, d time.Duration) Query {
	q := NewQuery(req, m, "refused", d)
	if len(req.Question) == 1 {
		inZone := zone != "" && (q.Name == zone || strings.HasSuffix(q.Name, "."+zone))
		switch {
		case inZone:
			q.Path = "zone"
		case zone != "" && forward:
			q.Path = "forward"
		}
	}
	return q
}

// respond returns the answer to req from the zone view (names). A name outside the zone gets the answer of the DNS
// servers forward, or REFUSED without them.
func respond(req *dns.Msg, zone string, names map[string][]Record, forward []string, udp bool) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Authoritative = true
	m.RecursionAvailable = false
	if req.Opcode != dns.OpcodeQuery || len(req.Question) != 1 || req.Question[0].Qclass != dns.ClassINET {
		m.Rcode = dns.RcodeRefused
		return m
	}
	q := req.Question[0]
	name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	switch {
	case zone != "" && name != zone && !strings.HasSuffix(name, "."+zone) && len(forward) > 0:
		// The mode full: the DNS servers of the admin answer (plans/24).
		return Forward(req, forward, udp)
	case zone == "" || (name != zone && !strings.HasSuffix(name, "."+zone)):
		m.Rcode = dns.RcodeRefused
		m.Authoritative = false
	default:
		m.Answer, m.Rcode = answer(names, name, q.Qtype)
		rotate(m.Answer, rotation.Add(1))
	}
	if o := req.IsEdns0(); o != nil {
		m.SetEdns0(o.UDPSize(), false)
	}
	return m
}

// rotation is the counter of the round robin of rotate.
var rotation atomic.Uint64

// rotate turns the records after the CNAMEs of an answer by n (round robin, plan 73 DR-11): a name with more
// addresses (the shared name of a workload class, the name of a service on more hosts) gives another address first
// in each answer. A client that sorts the addresses itself (RFC 6724) keeps its order.
func rotate(rrs []dns.RR, n uint64) {
	i := 0
	for i < len(rrs) && rrs[i].Header().Rrtype == dns.TypeCNAME {
		i++
	}
	tail := rrs[i:]
	if len(tail) < 2 {
		return
	}
	k := int(n % uint64(len(tail)))
	slices.Reverse(tail[:k])
	slices.Reverse(tail[k:])
	slices.Reverse(tail)
}

// truncateUDP cuts the answer m for a UDP client to the size of its query (512 bytes without EDNS) and sets TC. A
// spoofed source thus gets no answer that is larger than the query permits (S-291, SR-2026-12-13).
func truncateUDP(w dns.ResponseWriter, req, m *dns.Msg) {
	if _, udp := w.RemoteAddr().(*net.UDPAddr); !udp {
		return
	}
	size := dns.MinMsgSize
	if o := req.IsEdns0(); o != nil {
		size = int(o.UDPSize())
	}
	m.Truncate(size)
}

// answer resolves name in the zone: the records of the type, or a CNAME chain in the zone.
func answer(names map[string][]Record, name string, qtype uint16) ([]dns.RR, int) {
	var out []dns.RR
	for range maxCNAME {
		recs, ok := lookup(names, name)
		if !ok {
			if len(out) > 0 {
				return out, dns.RcodeSuccess // the target of a CNAME is not in the view
			}
			return nil, dns.RcodeNameError
		}
		var cname *Record
		for i, r := range recs {
			if r.Type == "CNAME" {
				cname = &recs[i]
			}
		}
		if cname != nil && qtype != dns.TypeCNAME {
			out = append(out, rr(*cname))
			name = cname.Value
			if _, in := lookup(names, name); !in {
				return out, dns.RcodeSuccess // outside the zone view: the client follows the chain
			}
			continue
		}
		for _, r := range recs {
			if qtype == dns.TypeANY || dns.StringToType[r.Type] == qtype {
				out = append(out, rr(r))
			}
		}
		return out, dns.RcodeSuccess // NODATA when the name has no record of the type
	}
	return out, dns.RcodeServerFailure // a loop of CNAMEs
}

// index returns the records by name, with an empty entry for each empty non-terminal of the zone (a name that has
// only names below it, also the zone itself): such a name exists, it gets NODATA and no answer of a wildcard
// (RFC 4592).
func index(zone string, recs []Record) map[string][]Record {
	names := map[string][]Record{}
	for _, r := range recs {
		names[r.Name] = append(names[r.Name], r)
	}
	for _, r := range recs {
		for p := parent(r.Name); p != "" && (p == zone || strings.HasSuffix(p, "."+zone)); p = parent(p) {
			if _, ok := names[p]; ok {
				break // its parents are in the map already, or the zone is reached
			}
			names[p] = []Record{}
		}
	}
	return names
}

// parent returns the name without its first label ("" for a name of one label).
func parent(name string) string {
	_, p, _ := strings.Cut(name, ".")
	return p
}

// lookup returns the records of a name: its own, or the records of the wildcard of its closest encloser with the
// name (RFC 4592, plan 59 §4). A name with records or with names below it does not get the wildcard.
func lookup(names map[string][]Record, name string) ([]Record, bool) {
	if recs, ok := names[name]; ok {
		return recs, true
	}
	for p := parent(name); p != ""; p = parent(p) {
		if _, ok := names[p]; !ok {
			continue
		}
		w := names["*."+p] // the closest encloser p: only its wildcard
		if len(w) == 0 {
			return nil, false
		}
		out := make([]Record, len(w))
		for i, r := range w {
			r.Name = name
			out[i] = r
		}
		return out, true
	}
	return nil, false
}

func rr(r Record) dns.RR {
	h := dns.RR_Header{Name: dns.Fqdn(r.Name), Class: dns.ClassINET, Ttl: r.TTL, Rrtype: dns.StringToType[r.Type]}
	switch r.Type {
	case "A":
		return &dns.A{Hdr: h, A: net.ParseIP(r.Value).To4()}
	case "AAAA":
		return &dns.AAAA{Hdr: h, AAAA: net.ParseIP(r.Value)}
	}
	return &dns.CNAME{Hdr: h, Target: dns.Fqdn(r.Value)}
}

// boundConn is a UDP socket on one address, without the *net.UDPConn type for the DNS library (listenOn).
type boundConn struct{ net.PacketConn }
