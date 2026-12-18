package zone

import (
	"net"
	"sync"
	"testing"
	"time"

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

// lossyUpstream is a DNS server that drops the first `drop` queries (a tunnel with packet loss), then answers.
func lossyUpstream(t *testing.T, drop int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	seen := 0
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		seen++
		lost := seen <= drop
		mu.Unlock()
		if lost {
			return
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET,
			Ttl: 60}, A: net.ParseIP("192.0.2.8")})
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// TestForwardLoss (the owner, 2026-12-10: the DNS of a full tunnel with packet loss): a lost query is sent again
// within a second, and a silent first server does not delay the second one by the whole timeout.
func TestForwardLoss(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	start := time.Now()
	r := Forward(q, []string{lossyUpstream(t, 1)}, true)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("one lost query: %v", r)
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("one lost query took %s", d)
	}
	silent := lossyUpstream(t, 1000)
	start = time.Now()
	r = Forward(q, []string{silent, upstream(t)}, true)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "192.0.2.7" {
		t.Fatalf("a silent first server: %v", r)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("a silent first server delayed the answer by %s", d)
	}
	start = time.Now()
	if r := Forward(q, []string{silent}, true); r.Rcode != dns.RcodeServerFailure {
		t.Errorf("no answer: %v", r)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("SERVFAIL after %s", d)
	}
}

// answering is a DNS server that answers after delay with rcode (success: 192.0.2.7).
func answering(t *testing.T, delay time.Duration, rcode int) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(delay)
		m := new(dns.Msg)
		m.SetRcode(r, rcode)
		if rcode == dns.RcodeSuccess {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA,
				Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.7")})
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

// TestForwardPrefersAnswer (S-257, SR-2026-12-10): a fast SERVFAIL or REFUSED of the second server does not win over
// the answer of the first server that comes later; without a better answer, the error comes.
func TestForwardPrefersAnswer(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	for _, rc := range []int{dns.RcodeServerFailure, dns.RcodeRefused} {
		slow, bad := answering(t, 500*time.Millisecond, dns.RcodeSuccess), answering(t, 0, rc)
		if r := Forward(q, []string{slow, bad}, true); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Errorf("%s: %v", dns.RcodeToString[rc], r)
		}
	}
	if r := Forward(q, []string{answering(t, 0, dns.RcodeRefused)}, true); r.Rcode != dns.RcodeRefused {
		t.Errorf("only an error: %v", r)
	}
}

// TestS323ForwardLimit (S-323, SR-2026-12-14): when maxForwards queries are in progress, a new query gets SERVFAIL at
// once and does not start goroutines and sockets.
func TestS323ForwardLimit(t *testing.T) {
	up := upstream(t)
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	for range maxForwards {
		forwardSlots <- struct{}{}
	}
	start := time.Now()
	r := Forward(q, []string{up}, true)
	for range maxForwards {
		<-forwardSlots
	}
	if r.Rcode != dns.RcodeServerFailure || time.Since(start) > forwardRetry {
		t.Errorf("full: %v after %v", r.Rcode, time.Since(start))
	}
	if r := Forward(q, []string{up}, true); r.Rcode != dns.RcodeSuccess {
		t.Errorf("after the limit: %v", r)
	}
}

// bigUpstream is a DNS server on 127.0.0.1: over UDP it sets TC, over TCP it gives 60 A records (about 1 KB).
func bigUpstream(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	h := func(udp bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			if udp {
				m.Truncated = true
			} else {
				for i := 0; i < 60; i++ {
					m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA,
						Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, byte(i+1))})
				}
			}
			_ = w.WriteMsg(m)
		}
	}
	udp := &dns.Server{PacketConn: pc, Handler: h(true)}
	tcp := &dns.Server{Listener: l, Handler: h(false)}
	go func() { _ = udp.ActivateAndServe() }()
	go func() { _ = tcp.ActivateAndServe() }()
	t.Cleanup(func() { _ = udp.Shutdown(); _ = tcp.Shutdown() })
	return l.Addr().String()
}

// TestS291ForwardTruncatedForUDP (SR-2026-12-13): in the mode full, the stub gets a large answer over TCP for a
// truncated UDP answer; a UDP client gets at most its size (512 bytes without EDNS) with TC, so a spoofed source
// gets no amplified answer. A TCP client gets the full answer. Before the fix the UDP client got about 1 KB.
func TestS291ForwardTruncatedForUDP(t *testing.T) {
	s := NewStub()
	s.Set(&File{Mode: ModeFull, Zone: "home.internal", Addresses: []string{"10.87.0.17"},
		Networks: []string{"10.87.0.0/16"}, Servers: []string{bigUpstream(t)}})
	q := new(dns.Msg)
	q.SetQuestion("example.org.", dns.TypeA)
	w := &srcWriter{remote: &net.UDPAddr{IP: net.ParseIP("10.87.3.9"), Port: 4000}}
	s.ServeDNS(w, q)
	if w.msg == nil {
		t.Fatal("no answer")
	}
	b, err := w.msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > dns.MinMsgSize || !w.msg.Truncated {
		t.Errorf("UDP without EDNS: %d bytes, TC %v; want at most %d bytes with TC", len(b), w.msg.Truncated,
			dns.MinMsgSize)
	}
	w = &srcWriter{remote: &net.TCPAddr{IP: net.ParseIP("10.87.3.9"), Port: 4000}}
	s.ServeDNS(w, q)
	if w.msg == nil || len(w.msg.Answer) != 60 || w.msg.Truncated {
		t.Errorf("TCP: %v", w.msg)
	}
}
