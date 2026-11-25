package zone

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

// upstream is a DNS server on 127.0.0.1 that answers each A query with 192.0.2.7.
func upstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET,
			Ttl: 60}, A: net.ParseIP("192.0.2.7")})
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// TestForward: the mode full sends the names outside the zone to the DNS servers; the first server that answers
// wins; without an answer: SERVFAIL (plans/24).
func TestForward(t *testing.T) {
	up := upstream(t)
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	r := Forward(q, []string{"127.0.0.1:1", up}, true) // the first server does not answer
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.0.2.7" {
		t.Errorf("forward: %v", r)
	}
	if r := Forward(q, []string{"127.0.0.1:1"}, true); r.Rcode != dns.RcodeServerFailure {
		t.Errorf("no server: %v", r)
	}
}

func TestParseFull(t *testing.T) {
	ok := `{"mode":"full","zone":"home.internal","dev":"mg0","addresses":["10.87.0.2"],"servers":["10.87.0.53"],"search":["corp.example"]}`
	if f, err := Parse([]byte(ok)); err != nil || !f.Active() || f.Servers[0] != "10.87.0.53" {
		t.Errorf("full: %+v %v", f, err)
	}
	for _, bad := range []string{
		`{"mode":"full","zone":"home.internal","dev":"mg0","addresses":["10.87.0.2"]}`,
		`{"mode":"full","zone":"home.internal","dev":"mg0","addresses":["10.87.0.2"],"servers":["x"]}`,
		`{"mode":"split","zone":"home.internal","dev":"mg0","addresses":["10.87.0.2"],"search":["bad name"]}`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("no error: %s", bad)
		}
	}
}
