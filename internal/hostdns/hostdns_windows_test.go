package hostdns

import (
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// testNRPTKey is a rule of this test, not the rule of Magrathea.
const testNRPTKey = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{6D616772-6174-6865-6120-544553540001}`

// TestRegistryNRPT (plan 52 step f): Windows uses a rule that the keeper writes into the registry: the names of the
// test zone go to a DNS server on 127.0.0.1 port 53 (the port of the stub resolver of Windows); after Delete they do
// not. Level A runs as an elevated administrator.
func TestRegistryNRPT(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:53")
	if err != nil {
		t.Fatalf("port 53 on 127.0.0.1: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(r.Question[0].Name + " 5 IN A 10.87.9.9")
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	store := RegistryNRPT{Key: testNRPTKey}
	t.Cleanup(func() { _ = store.Delete(); store.Flush() })
	rule := NRPTRule{Namespace: ".magrathea-test.internal", Servers: []string{"127.0.0.1"}}
	if err := store.Set(rule); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get(); err != nil || !sameRule(got, &rule) {
		t.Fatalf("Get: %+v, %v", got, err)
	}
	store.Flush()
	resolve := func() string {
		out, _ := exec.Command("powershell", "-NoProfile", "-Command",
			"(Resolve-DnsName -Type A -DnsOnly host.magrathea-test.internal -ErrorAction SilentlyContinue).IPAddress").
			CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	var got string
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		if got = resolve(); got == "10.87.9.9" {
			break
		}
	}
	if got != "10.87.9.9" {
		policy, _ := exec.Command("powershell", "-NoProfile", "-Command", "Get-DnsClientNrptPolicy | Format-List").
			CombinedOutput()
		t.Fatalf("Windows does not use the rule: %q; the policy:\n%s", got, policy)
	}
	if err := store.Delete(); err != nil {
		t.Fatal(err)
	}
	store.Flush()
	if r, err := store.Get(); err != nil || r != nil {
		t.Errorf("after Delete: %+v, %v", r, err)
	}
	if got := resolve(); got == "10.87.9.9" {
		t.Errorf("the name resolves after Delete")
	}
}

// TestSocketOwners: the PID of a UDP socket and of a TCP listener of this process.
func TestSocketOwners(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	me := uint32(os.Getpid())
	up := pc.LocalAddr().(*net.UDPAddr).Port
	if got, err := socketOwners(false, netip.MustParseAddr("127.0.0.1"), up); err != nil || !slices.Equal(got, []uint32{me}) {
		t.Errorf("udp4: %v, %v (pid %d)", got, err, me)
	}
	tp := l.Addr().(*net.TCPAddr).Port
	if got, err := socketOwners(true, netip.MustParseAddr("::1"), tp); err != nil || !slices.Equal(got, []uint32{me}) {
		t.Errorf("tcp6: %v, %v (pid %d)", got, err, me)
	}
	if got, err := socketOwners(false, netip.MustParseAddr("127.0.0.1"), 1); err != nil || len(got) != 0 {
		t.Errorf("a free port: %v, %v", got, err)
	}
}

// TestServicePID: the process of a running service of Windows (the DNS client), an error for a missing service.
func TestServicePID(t *testing.T) {
	if pid, err := servicePID("Dnscache"); err != nil || pid == 0 {
		t.Errorf("Dnscache: %d, %v", pid, err)
	}
	if _, err := servicePID("MagratheaNoSuchService"); err == nil {
		t.Error("a missing service has a PID")
	}
}
