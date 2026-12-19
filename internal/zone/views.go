package zone

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/scm2342/magrathea/internal/ratelimit"
)

// Views answers the DNS of a WireGuard bridge (plan 58 §5): one zone view for each peer, selected by the source
// address of the query. A source that is not a peer gets no answer. A name outside the zone gets REFUSED, or the
// answer of the resolvers of the host (the option -dns forward of the bridge). Each peer has at most 50 queries a
// second.
type Views struct {
	mu      sync.RWMutex
	zone    string
	views   map[netip.Addr]map[string][]Record
	forward []string
	limit   ratelimit.Bucket
	now     func() time.Time
}

// PeerQueries is the limit of the queries of one peer: a burst, then one query each PeerQueryEvery (50 a second).
const (
	PeerQueries    = 50
	PeerQueryEvery = 20 * time.Millisecond
)

// NewViews returns views without peers.
func NewViews() *Views {
	return &Views{views: map[netip.Addr]map[string][]Record{}, now: time.Now,
		limit: ratelimit.Bucket{Burst: PeerQueries, Every: PeerQueryEvery}}
}

// CheckRecord checks a record of the zone z (the rules of Parse).
func CheckRecord(z string, r Record) error {
	name, wildcard := strings.CutPrefix(r.Name, "*.") // plan 59 §4: a wildcard, only A and AAAA
	if !ValidName(name) || (name != z && !strings.HasSuffix(name, "."+z)) || wildcard && r.Type == "CNAME" {
		return fmt.Errorf("zone: record name %q is not in %s", r.Name, z)
	}
	switch r.Type {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(r.Value)
		if err != nil || (r.Type == "A") != ip.Is4() {
			return fmt.Errorf("zone: %s record %s: %q", r.Type, r.Name, r.Value)
		}
	case "CNAME":
		if !ValidName(r.Value) {
			return fmt.Errorf("zone: CNAME record %s: %q", r.Name, r.Value)
		}
	default:
		return fmt.Errorf("zone: record type %q", r.Type)
	}
	return nil
}

// Set replaces the views: the records for each source address (both addresses of a peer), and the resolvers for the
// names outside the zone (nil: REFUSED).
func (v *Views) Set(zone string, views map[netip.Addr][]Record, forward []string) {
	byAddr := map[netip.Addr]map[string][]Record{}
	for a, recs := range views {
		byAddr[a.Unmap()] = index(zone, recs)
	}
	v.mu.Lock()
	v.zone, v.views, v.forward = zone, byAddr, forward
	v.mu.Unlock()
}

// ServeDNS answers one query.
func (v *Views) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	var ip netip.Addr
	_, udp := w.RemoteAddr().(*net.UDPAddr)
	switch a := w.RemoteAddr().(type) {
	case *net.UDPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
	case *net.TCPAddr:
		ip, _ = netip.AddrFromSlice(a.IP)
	}
	ip = ip.Unmap()
	v.mu.RLock()
	zone, names, ok, forward := v.zone, v.views[ip], v.views[ip] != nil, v.forward
	v.mu.RUnlock()
	if !ok {
		return // not a peer: no answer
	}
	if v.limit.Allow(ip.String(), v.now()) > 0 {
		return // more than 50 queries a second
	}
	m := respond(req, zone, names, forward, udp)
	truncateUDP(w, req, m)
	_ = w.WriteMsg(m)
}

// Serve answers on the sockets pc (UDP) and l (TCP) until stop. On Linux, the UDP socket takes only the packets of
// the interface dev (S-291); lookup names the interface of an index (nil: in the namespace of the thread that reads;
// a socket of another network namespace needs a lookup there). The queries to the resolvers leave from the namespace
// of the thread that answers.
func (v *Views) Serve(pc net.PacketConn, l net.Listener, dev string, lookup IfaceLookup) (stop func(), err error) {
	in, err := ingressConnLookup(pc, func() string { return dev }, lookup)
	if err != nil {
		return nil, err
	}
	udp := &dns.Server{PacketConn: in, Handler: v}
	tcp := &dns.Server{Listener: LimitPerSource(l, perSourceTCP), Handler: v, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	return func() { _ = udp.Shutdown(); _ = tcp.Shutdown() }, nil
}

// HostResolvers returns the resolvers of /etc/resolv.conf as host:port.
func HostResolvers() ([]string, error) {
	c, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range c.Servers {
		out = append(out, net.JoinHostPort(s, c.Port))
	}
	return out, nil
}
