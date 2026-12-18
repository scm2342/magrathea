package zone

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestViewsLookup (plan 58 §5, S-291): the UDP socket of a bridge takes only the packets of the interface that the
// lookup of the namespace of the bridge names; the lookup of the host is not used.
func TestViewsLookup(t *testing.T) {
	for _, c := range []struct {
		name string
		want bool
	}{{"wg0", true}, {"eth0", false}} {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			t.Fatal(err)
		}
		v := NewViews()
		v.Set("home.internal", map[netip.Addr][]Record{netip.MustParseAddr("127.0.0.1"): nil}, nil)
		name := c.name
		stop, err := v.Serve(pc, l, "wg0", func(int) (string, bool, error) { return name, false, nil })
		if err != nil {
			t.Fatal(err)
		}
		m := new(dns.Msg)
		m.SetQuestion("x.home.internal.", dns.TypeA)
		_, _, err = (&dns.Client{Timeout: 300 * time.Millisecond}).Exchange(m, pc.LocalAddr().String())
		if (err == nil) != c.want {
			t.Errorf("interface %s: answer %v, want %v", c.name, err == nil, c.want)
		}
		stop()
	}
}
