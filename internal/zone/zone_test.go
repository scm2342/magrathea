package zone

import (
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func view() *File {
	return &File{Mode: ModeSplit, Zone: "home.internal", Dev: "mg0", Addresses: []string{"10.87.0.2"}, Records: []Record{
		{Name: "laptop.alice.home.internal", Type: "A", Value: "10.87.0.2", TTL: 60},
		{Name: "laptop.alice.home.internal", Type: "AAAA", Value: "fd00::2", TTL: 60},
		{Name: "gitlab.home.internal", Type: "A", Value: "10.87.0.30", TTL: 300},
		{Name: "docs.home.internal", Type: "CNAME", Value: "gitlab.home.internal", TTL: 300},
		{Name: "web.home.internal", Type: "CNAME", Value: "example.org", TTL: 300},
		{Name: "loop1.home.internal", Type: "CNAME", Value: "loop2.home.internal", TTL: 300},
		{Name: "loop2.home.internal", Type: "CNAME", Value: "loop1.home.internal", TTL: 300},
	}}
}

func TestParse(t *testing.T) {
	f, err := Parse(view().Marshal())
	if err != nil || len(f.Records) != 7 {
		t.Fatalf("parse: %v %+v", err, f)
	}
	if f, err := Parse([]byte(`{"mode":"off","reason":"turned off on this device"}`)); err != nil || f.Mode != ModeOff {
		t.Errorf("off: %v %+v", err, f)
	}
	// macOS (plan 51 §2): no device name; Nebula takes the next free utunN.
	if v := view(); func() bool { v.Dev = ""; _, err := Parse(v.Marshal()); return err != nil }() {
		t.Error("a view without a device name (macOS) is refused")
	}
	for _, bad := range []func(*File){
		func(f *File) { f.Mode = "full" },
		func(f *File) { f.Zone = "Home.internal" },
		func(f *File) { f.Zone = "~." }, // a routing domain for all names
		func(f *File) { f.Dev = "mg0; rm -rf /" },
		func(f *File) { f.Addresses = nil },
		func(f *File) { f.Addresses = []string{"fe80::1%mg0"} },
		func(f *File) { f.Records[0].Name = "laptop.example.org" },
		func(f *File) { f.Records[0].Value = "fd00::1" },
		func(f *File) { f.Records[3].Value = "not a name" },
		func(f *File) { f.Records[0].Type = "TXT" },
	} {
		v := view()
		bad(v)
		if _, err := Parse(v.Marshal()); err == nil {
			t.Errorf("accepted: %s", v.Marshal())
		}
	}
}

func freePort(t *testing.T) int {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// TestStub: the stub answers the zone view over UDP and TCP (plans/21).
func TestStub(t *testing.T) {
	s := NewStub()
	s.Set(view())
	port := freePort(t)
	if err := s.Sync([]string{"127.0.0.1"}, port); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	query := func(netw, name string, qtype uint16) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), qtype)
		c := &dns.Client{Net: netw}
		r, _, err := c.Exchange(m, addr)
		if err != nil {
			t.Fatalf("%s %s: %v", netw, name, err)
		}
		return r
	}
	answers := func(r *dns.Msg) string {
		var out []string
		for _, rr := range r.Answer {
			out = append(out, strings.ReplaceAll(rr.String(), "\t", " "))
		}
		return strings.Join(out, "; ")
	}
	for _, c := range []struct {
		name  string
		qtype uint16
		rcode int
		want  string
	}{
		{"laptop.alice.home.internal", dns.TypeA, dns.RcodeSuccess, "laptop.alice.home.internal. 60 IN A 10.87.0.2"},
		{"LAPTOP.Alice.home.internal", dns.TypeAAAA, dns.RcodeSuccess, "laptop.alice.home.internal. 60 IN AAAA fd00::2"},
		{"docs.home.internal", dns.TypeA, dns.RcodeSuccess,
			"docs.home.internal. 300 IN CNAME gitlab.home.internal.; gitlab.home.internal. 300 IN A 10.87.0.30"},
		{"web.home.internal", dns.TypeA, dns.RcodeSuccess, "web.home.internal. 300 IN CNAME example.org."},
		{"gitlab.home.internal", dns.TypeAAAA, dns.RcodeSuccess, ""}, // NODATA
		{"nas.home.internal", dns.TypeA, dns.RcodeNameError, ""},
		{"loop1.home.internal", dns.TypeA, dns.RcodeServerFailure,
			"loop1.home.internal. 300 IN CNAME loop2.home.internal.; loop2.home.internal. 300 IN CNAME loop1.home.internal.; " +
				"loop1.home.internal. 300 IN CNAME loop2.home.internal.; loop2.home.internal. 300 IN CNAME loop1.home.internal.; " +
				"loop1.home.internal. 300 IN CNAME loop2.home.internal.; loop2.home.internal. 300 IN CNAME loop1.home.internal.; " +
				"loop1.home.internal. 300 IN CNAME loop2.home.internal.; loop2.home.internal. 300 IN CNAME loop1.home.internal."},
		{"example.org", dns.TypeA, dns.RcodeRefused, ""},
	} {
		for _, netw := range []string{"udp", "tcp"} {
			r := query(netw, c.name, c.qtype)
			if r.Rcode != c.rcode || answers(r) != c.want {
				t.Errorf("%s %s %s: rcode %s, answer %q; want %s, %q", netw, c.name, dns.TypeToString[c.qtype],
					dns.RcodeToString[r.Rcode], answers(r), dns.RcodeToString[c.rcode], c.want)
			}
			if c.rcode != dns.RcodeRefused && !r.Authoritative {
				t.Errorf("%s %s: not authoritative", netw, c.name)
			}
		}
	}
	// The mode off: the stub refuses all names; Sync without addresses closes the listeners.
	s.Set(&File{Mode: ModeOff})
	if r := query("udp", "gitlab.home.internal", dns.TypeA); r.Rcode != dns.RcodeRefused {
		t.Errorf("mode off: %s", dns.RcodeToString[r.Rcode])
	}
	if err := s.Sync(nil, port); err != nil {
		t.Fatal(err)
	}
	if _, _, listen, _ := s.Status(); len(listen) != 0 {
		t.Errorf("listeners after Sync(nil): %v", listen)
	}
	// An address that does not bind (here: the port is in use; on a host, the interface of Nebula is not there yet):
	// an error, and a later Sync tries again. S-275: not with a foreign address, which binds with ip_nonlocal_bind.
	busy, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	busyPort := busy.LocalAddr().(*net.UDPAddr).Port
	if err := s.Sync([]string{"127.0.0.1"}, busyPort); err == nil {
		t.Error("bind of a port in use")
	}
	busy.Close()
	if err := s.Sync([]string{"127.0.0.1"}, busyPort); err != nil {
		t.Errorf("the next Sync after the port is free: %v", err)
	}
	s.Close()
}

// srcWriter is a dns.ResponseWriter with a source address; it keeps the answer.
type srcWriter struct {
	remote net.Addr
	msg    *dns.Msg
}

func (w *srcWriter) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("10.87.0.17"), Port: 53}
}
func (w *srcWriter) RemoteAddr() net.Addr        { return w.remote }
func (w *srcWriter) WriteMsg(m *dns.Msg) error   { w.msg = m; return nil }
func (w *srcWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *srcWriter) Close() error                { return nil }
func (w *srcWriter) TsigStatus() error           { return nil }
func (w *srcWriter) TsigTimersOnly(bool)         {}
func (w *srcWriter) Hijack()                     {}

// TestS265StubOnlyOverlay (SR-2026-12-12): the stub resolver answers a query from the host itself (loopback) and from
// the overlay networks of the certificate; a host of the local network that sends a packet to the overlay address
// (the weak host model of Linux) gets no answer. Before the fix it got the zone view and, in the mode full, the
// answers of the DNS servers of the admin.
func TestS265StubOnlyOverlay(t *testing.T) {
	s := NewStub()
	s.Set(&File{Mode: ModeSplit, Zone: "home.internal", Addresses: []string{"10.87.0.17"},
		Networks: []string{"10.87.0.0/16", "fd87::/64"},
		Records:  []Record{{Name: "nas.home.internal", Type: "A", Value: "10.87.0.5", TTL: 60}}})
	q := new(dns.Msg)
	q.SetQuestion("nas.home.internal.", dns.TypeA)
	for _, c := range []struct {
		src  string
		want bool
	}{
		{"10.87.0.17", true}, // the host itself through its overlay address (systemd-resolved)
		{"10.87.3.9", true},  // a peer through Nebula
		{"127.0.0.1", true},
		{"[fd87::9]", true},
		{"192.168.1.50", false}, // the same Wi-Fi
		{"[2001:db8::1]", false},
	} {
		w := &srcWriter{remote: &net.UDPAddr{IP: net.ParseIP(strings.Trim(c.src, "[]")), Port: 4000}}
		s.ServeDNS(w, q)
		if got := w.msg != nil && len(w.msg.Answer) > 0; got != c.want {
			t.Errorf("a query from %s: answered %v, want %v", c.src, got, c.want)
		}
	}
}

// TestStubObserver (plan 75 step c): the observer gets each answered query with the name, the type, the path and the
// result; a query of a source outside the overlay is not answered and not observed.
func TestStubObserver(t *testing.T) {
	s := NewStub()
	s.Set(&File{Mode: ModeSplit, Zone: "home.internal", Addresses: []string{"10.87.0.17"},
		Networks: []string{"10.87.0.0/16"},
		Records:  []Record{{Name: "nas.home.internal", Type: "A", Value: "10.87.0.5", TTL: 60}}})
	var got []Query
	s.SetObserver(func(q Query) { got = append(got, q) })
	ask := func(name string, src string) {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		s.ServeDNS(&srcWriter{remote: &net.UDPAddr{IP: net.ParseIP(src), Port: 4000}}, q)
	}
	ask("NAS.home.internal.", "127.0.0.1")
	ask("example.com.", "127.0.0.1")
	ask("nas.home.internal.", "192.168.1.50")
	if len(got) != 2 {
		t.Fatalf("observed %+v", got)
	}
	if g := got[0]; g.Name != "nas.home.internal" || g.Type != "A" || g.Path != "zone" || g.Rcode != "NOERROR" || g.Answers != 1 {
		t.Errorf("the zone query: %+v", g)
	}
	if g := got[1]; g.Name != "example.com" || g.Path != "refused" || g.Rcode != "REFUSED" {
		t.Errorf("the query outside the zone: %+v", g)
	}
	s.SetObserver(nil)
	ask("nas.home.internal.", "127.0.0.1")
	if len(got) != 2 {
		t.Fatal("observed after SetObserver(nil)")
	}
}
