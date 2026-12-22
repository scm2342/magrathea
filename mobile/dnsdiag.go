package mobile

import (
	"log/slog"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// The diagnosis of the DNS of the core (question 535; plan 11, section 3, "Diagnosis data"): the core counts the
// queries of each path and writes each forward failure into the log (the ring of the debug mode, and logcat) with the
// path, the server and the rcode or the error. Never the name of a query: a name tells what the user does.

// The paths of a query: the zone of the network (the stub of the core), the DNS servers of the underlay (the sockets
// of the app), or a DNS server in the tunnel (through Nebula).
const (
	pathZone     = "zone"
	pathUnderlay = "underlay"
	pathTunnel   = "tunnel"
)

// diagRepeat: the same failure (path, server, error) is logged once in this time; the next line has the number of
// the repeats. The ring of the debug mode keeps 2000 lines, and a broken network makes a failure for each query.
const diagRepeat = time.Minute

// dnsPathCount are the counters of one path.
type dnsPathCount struct {
	Queries  uint64 `json:"queries"`
	Failures uint64 `json:"failures"`
}

type diagKey struct{ path, server, reason string }

type diagSeen struct {
	at       time.Time
	repeated int
}

// dnsDiag keeps the counters and logs the failures.
type dnsDiag struct {
	mu     sync.Mutex
	log    *slog.Logger
	now    func() time.Time
	counts map[string]dnsPathCount
	seen   map[diagKey]diagSeen
}

func newDNSDiag() *dnsDiag {
	return &dnsDiag{log: slog.New(slog.DiscardHandler), now: time.Now, counts: map[string]dnsPathCount{},
		seen: map[diagKey]diagSeen{}}
}

func (d *dnsDiag) setLog(l *slog.Logger) {
	d.mu.Lock()
	d.log = l
	d.mu.Unlock()
}

// query counts a query on the path.
func (d *dnsDiag) query(path string) {
	d.mu.Lock()
	c := d.counts[path]
	c.Queries++
	d.counts[path] = c
	d.mu.Unlock()
}

// failure counts a failure on the path and logs it (at most once in diagRepeat for the same server and error).
func (d *dnsDiag) failure(path, server, reason string) {
	d.mu.Lock()
	c := d.counts[path]
	c.Failures++
	d.counts[path] = c
	now := d.now()
	k := diagKey{path, server, reason}
	s, ok := d.seen[k]
	if ok && now.Sub(s.at) < diagRepeat {
		s.repeated++
		d.seen[k] = s
		d.mu.Unlock()
		return
	}
	for old, v := range d.seen { // keep the map small
		if now.Sub(v.at) >= diagRepeat {
			delete(d.seen, old)
		}
	}
	d.seen[k] = diagSeen{at: now}
	log := d.log
	d.mu.Unlock()
	args := []any{"path", path, "server", server, "error", reason}
	if s.repeated > 0 {
		args = append(args, "repeated", s.repeated)
	}
	log.Warn("dns: a forward failed", args...)
}

// snapshot returns the counters of the paths.
func (d *dnsDiag) snapshot() map[string]dnsPathCount {
	d.mu.Lock()
	defer d.mu.Unlock()
	return maps.Clone(d.counts)
}

// failed returns the error of an answer for the log: the rcode SERVFAIL or REFUSED, or "no answer"; empty: an
// answer (also NXDOMAIN: the name does not exist, the server works).
func failed(m *dns.Msg) string {
	switch {
	case m == nil:
		return "no answer"
	case m.Rcode == dns.RcodeServerFailure || m.Rcode == dns.RcodeRefused:
		return dns.RcodeToString[m.Rcode]
	}
	return ""
}

// rcodeOf returns the error of a packed answer from Nebula (the rcode in the header); empty: an answer.
func rcodeOf(payload []byte) string {
	if len(payload) < 4 {
		return "a short answer"
	}
	switch rc := int(payload[3] & 0x0f); rc {
	case dns.RcodeServerFailure, dns.RcodeRefused:
		return dns.RcodeToString[rc]
	}
	return ""
}

func serverList(servers []string) string {
	if len(servers) == 0 {
		return "none"
	}
	return strings.Join(servers, ",")
}
