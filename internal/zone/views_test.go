package zone

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestViews (plan 58 §5): the DNS of a bridge answers each peer from its own view, gives no answer to a source that
// is not a peer, refuses names outside the zone, and limits the queries of a peer.
func TestViews(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	v := NewViews()
	stop, err := v.Serve(pc, l, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	addr := pc.LocalAddr().String()
	ask := func(name string, net string) (*dns.Msg, error) {
		c := &dns.Client{Net: net, Timeout: 300 * time.Millisecond}
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), dns.TypeA)
		r, _, err := c.Exchange(m, addr)
		return r, err
	}
	// Not a peer: no answer.
	v.Set("home.internal", map[netip.Addr][]Record{netip.MustParseAddr("10.99.0.2"): {{Name: "laptop.alice.home.internal",
		Type: "A", Value: "10.87.0.2", TTL: 60}}}, nil)
	if _, err := ask("laptop.alice.home.internal", "udp"); err == nil {
		t.Fatal("an answer to a source that is not a peer")
	}
	// The peer (here 127.0.0.1) gets its view.
	v.Set("home.internal", map[netip.Addr][]Record{netip.MustParseAddr("127.0.0.1"): {{Name: "laptop.alice.home.internal",
		Type: "A", Value: "10.87.0.2", TTL: 60}}}, nil)
	for _, n := range []string{"udp", "tcp"} {
		r, err := ask("laptop.alice.home.internal", n)
		if err != nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatalf("%s: the name of the view: %v %v", n, r, err)
		}
	}
	if r, err := ask("gw.alice.home.internal", "udp"); err != nil || r.Rcode != dns.RcodeNameError {
		t.Errorf("a name outside the view: %v %v", r, err)
	}
	if r, err := ask("example.org", "udp"); err != nil || r.Rcode != dns.RcodeRefused {
		t.Errorf("a name outside the zone: %v %v", r, err)
	}
	// The limit: at most PeerQueries at once.
	lost := 0
	for range PeerQueries + 20 {
		if _, err := ask("laptop.alice.home.internal", "udp"); err != nil {
			lost++
		}
	}
	if lost == 0 {
		t.Error("no limit of the queries of a peer")
	}
}

// TestCheckRecord: the records of a bridge view have the rules of the zone file.
func TestCheckRecord(t *testing.T) {
	for _, bad := range []Record{{Name: "x.other", Type: "A", Value: "10.0.0.1"}, {Name: "x.home.internal", Type: "A",
		Value: "fd00::1"}, {Name: "x.home.internal", Type: "TXT", Value: "a"}} {
		if CheckRecord("home.internal", bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if err := CheckRecord("home.internal", Record{Name: "x.home.internal", Type: "AAAA", Value: "fd00::1"}); err != nil {
		t.Error(err)
	}
}
