package agent

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/scm2342/magrathea/internal/hostnet"
	"github.com/scm2342/magrathea/internal/zone"
)

// TestSandbox (plan 57 step g, question 481): after Sandbox, the agent of OpenBSD writes its state folder, serves its
// socket, reaches the Nebula socket and the network, and reads the files of the system that it needs; a file outside
// is not visible. The sandbox can not be undone: a child process of the test has it. A violation of pledge ends the
// child (SIGABRT): the test fails then (a fork without the promise proc too, so the test does not try one). The
// stub resolver serves on IPv6 and IPv4 in the sandbox.
func TestSandbox(t *testing.T) {
	if os.Getenv("MAGRATHEA_SANDBOX_CHILD") == "1" {
		sandboxChild()
		return
	}
	base := t.TempDir()
	for _, d := range []string{"state", "run", "nebula"} {
		if err := os.Mkdir(filepath.Join(base, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// The Nebula socket: a server of the parent.
	l, err := net.Listen("unix", filepath.Join(base, "nebula", "nebula.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	cmd := exec.Command(os.Args[0], "-test.run", "^TestSandbox$")
	cmd.Env = append(os.Environ(), "MAGRATHEA_SANDBOX_CHILD=1", "SANDBOX_BASE="+base, "SANDBOX_TCP="+tcp.Addr().String())
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "sandbox: all checks") {
		t.Fatalf("the child: %v\n%s", err, out)
	}
}

// sandboxChild applies the sandbox and checks it; it prints the result and exits.
func sandboxChild() {
	base := os.Getenv("SANDBOX_BASE")
	fail := func(what string, err error) {
		os.Stdout.WriteString("sandbox: " + what + ": " + errString(err) + "\n")
		os.Exit(1)
	}
	opts := Options{Dir: filepath.Join(base, "state"), SocketPath: filepath.Join(base, "run", "agent.sock"),
		NebulaSocket: filepath.Join(base, "nebula", "nebula.sock"), JoinFile: "/etc/magrathea/join.mgjoin"}
	if err := Sandbox(opts, false); err != nil {
		fail("Sandbox", err)
	}
	if err := os.WriteFile(filepath.Join(opts.Dir, "f"), []byte("x"), 0o600); err != nil {
		fail("write the state", err)
	}
	if err := os.Chmod(filepath.Join(opts.Dir, "f"), 0o640); err != nil {
		fail("chmod in the state", err)
	}
	l, err := net.Listen("unix", opts.SocketPath)
	if err != nil {
		fail("the agent socket", err)
	}
	_ = l.Close()
	c, err := net.Dial("unix", opts.NebulaSocket)
	if err != nil {
		fail("the Nebula socket", err)
	}
	_ = c.Close()
	c, err = net.Dial("tcp", os.Getenv("SANDBOX_TCP"))
	if err != nil {
		fail("TCP", err)
	}
	_ = c.Close()
	for _, f := range []string{"/etc/ssl/cert.pem", "/etc/resolv.conf", "/etc/passwd", "/etc/group",
		"/usr/share/zoneinfo/UTC"} {
		if _, err := os.ReadFile(f); err != nil {
			fail("read "+f, err)
		}
	}
	if _, err := os.ReadFile("/etc/fstab"); err == nil {
		fail("read /etc/fstab", nil)
	}
	if _, err := os.ReadDir(filepath.Join(base, "..")); err == nil {
		fail("read the folder above", nil)
	}
	// The stub resolver on an IPv6 address (level B, plan 57 step k): the DNS library set IPV6_RECVPKTINFO on the
	// socket, which pledge does not permit (the agent ended with SIGABRT on each device with IPv6 overlay addresses).
	stub := zone.NewStub()
	stub.Set(&zone.File{Mode: zone.ModeSplit, Zone: "home.internal", Addresses: []string{"::1"},
		Records: []zone.Record{{Name: "n1.home.internal", Type: "AAAA", Value: "fd00::1"}}})
	port := 25353
	if err := stub.Sync([]string{"::1", "127.0.0.1"}, port); err != nil {
		fail("the stub resolver", err)
	}
	for _, a := range []string{"[::1]", "127.0.0.1"} {
		m := new(dns.Msg)
		m.SetQuestion("n1.home.internal.", dns.TypeAAAA)
		c := &dns.Client{Net: "udp", Timeout: 3 * time.Second}
		r, _, err := c.Exchange(m, a+":"+strconv.Itoa(port))
		if err != nil || len(r.Answer) != 1 {
			fail("a query to the stub resolver on "+a, err)
		}
	}
	stub.Close()
	// The scope network of the debug mode (question 535): the interfaces (sysctl NET_RT_IFLIST) and the resolver of the
	// underlay in the sandbox.
	if _, err := hostnet.Connected(nil); err != nil {
		fail("the interfaces", err)
	}
	if r := hostnet.Collect(filepath.Join(base, "state", "current")); len(r.Underlay.Errors) > 0 {
		fail("the underlay: "+strings.Join(r.Underlay.Errors, "; "), nil)
	}
	os.Stdout.WriteString("sandbox: all checks passed\n")
	os.Exit(0)
}

func errString(err error) string {
	if err == nil {
		return "no error"
	}
	return err.Error()
}
