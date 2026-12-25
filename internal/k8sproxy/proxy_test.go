package k8sproxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/overlayproxy"
	"github.com/scm2342/magrathea/internal/pki"
	"github.com/slackhq/nebula"
	"github.com/slackhq/nebula/config"
	"github.com/slackhq/nebula/overlay"
	"github.com/slackhq/nebula/service"
	"go.yaml.in/yaml/v3"
)

func TestParseConfig(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	good := "network:\n  fingerprint: " + fp + "\n  endpoints: [https://192.0.2.1:4433]\n  pins: [" + fp + "]\n" +
		"publication: k8p_1\nbackend: gitlab.tools.svc\nports:\n- port: 443\n- port: 22\n  target: 2222\n"
	c, err := ParseConfig([]byte(good))
	if err != nil || c.Keys != "memory" || c.TokenFile != DefaultTokenFile || c.Ports[0].Target != 443 ||
		c.Ports[1].Target != 2222 || c.Ports[0].Protocol != "tcp" {
		t.Fatalf("%+v, %v", c, err)
	}
	for name, edit := range map[string]func(string) string{
		"unknown key":     func(s string) string { return s + "other: 1\n" },
		"publication":     func(s string) string { return strings.Replace(s, "k8p_1", "dev_1", 1) },
		"fingerprint":     func(s string) string { return strings.Replace(s, "fingerprint: "+fp, "fingerprint: ab", 1) },
		"keys":            func(s string) string { return s + "keys: disk\n" },
		"no backend":      func(s string) string { return strings.Replace(s, "backend: gitlab.tools.svc\n", "", 1) },
		"no endpoints":    func(s string) string { return strings.Replace(s, "[https://192.0.2.1:4433]", "[]", 1) },
		"a port of zero":  func(s string) string { return s + "- port: 0\n" },
		"no pins":         func(s string) string { return strings.Replace(s, "pins: ["+fp+"]", "pins: []", 1) },
		"not a hex pin":   func(s string) string { return strings.Replace(s, "pins: ["+fp+"]", "pins: [xyz]", 1) },
		"secret no store": nil,
		// S-352 (SR-2026-12-15): only https endpoints.
		"http": func(s string) string { return strings.Replace(s, "https://192.0.2.1:4433", "http://192.0.2.1:4433", 1) },
		"host": func(s string) string { return strings.Replace(s, "https://192.0.2.1:4433", "https://", 1) },
		// Plan 59 §5: only version 2 of the PROXY protocol.
		"proxy protocol v1": func(s string) string { return s + "proxy_protocol: v1\n" },
	} {
		if edit == nil {
			continue
		}
		if _, err := ParseConfig([]byte(edit(good))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The ports of the forwarder: the target of each TCP port; with proxy_protocol v2 the header on each port.
	if got := fmt.Sprint(c.forwardPorts()); got != "[{443 gitlab.tools.svc:443 false false false} {22 gitlab.tools.svc:2222 false false false}]" {
		t.Errorf("the ports: %s", got)
	}
	v2, err := ParseConfig([]byte(good + "proxy_protocol: v2\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(v2.forwardPorts()); got != "[{443 gitlab.tools.svc:443 true false true} {22 gitlab.tools.svc:2222 true false true}]" {
		t.Errorf("the ports with the PROXY protocol: %s", got)
	}
	c.Keys = "secret"
	if _, err := New(c, nil, "test", slog.Default()); err == nil {
		t.Error("keys secret without a store")
	}
}

type m = map[string]any

// udpPort is a free UDP port of the loopback.
func udpPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// TestDataPath (plan 56 §9.2): a client in the overlay connects to the port of the Service on the overlay address of
// the proxy; the proxy connects to the backend and copies the data both ways. Another port is closed. The proxy is
// ready when its certificate is valid and the lighthouse has a tunnel.
func TestDataPath(t *testing.T) {
	now := time.Now()
	ca, err := pki.NewCA("test", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, _ := ca.Cert.MarshalPEM()
	prefix := func(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }

	// The backend: answers each line in capitals.
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				_, _ = io.WriteString(c, strings.ToUpper(line))
			}()
		}
	}()

	// The client: a lighthouse in the same process (mg:member).
	lhPort := udpPort(t)
	lhPub, lhPriv, _ := pki.NewNebulaKey()
	lhCert, err := ca.Issue(pki.HostCertRequest{Name: "lh", Networks: prefix("10.87.0.1/16"), Groups: []string{"mg:member"},
		PublicKey: lhPub, Lifetime: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	lhCertPEM, _ := lhCert.MarshalPEM()
	lhYAML, _ := yaml.Marshal(m{"pki": m{"ca": string(caPEM), "cert": string(lhCertPEM), "key": string(pki.MarshalNebulaPrivateKeyPEM(lhPriv))},
		"lighthouse": m{"am_lighthouse": true}, "listen": m{"host": "127.0.0.1", "port": lhPort},
		"firewall": m{"outbound": []m{{"proto": "any", "port": "any", "host": "any"}},
			"inbound": []m{{"proto": "any", "port": "any", "host": "any"}}},
		"handshakes": m{"try_interval": "200ms"}})
	var lc config.C
	if err := lc.LoadString(string(lhYAML)); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	lctrl, err := nebula.Main(&lc, false, "test", log, overlay.NewUserDeviceFromConfig)
	if err != nil {
		t.Fatal(err)
	}
	client, err := service.New(lctrl)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// The proxy: the device configuration of a node (only the members reach tcp/443).
	keys, err := NewKeys()
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := keys.NebulaPublic()
	pc, err := ca.Issue(pki.HostCertRequest{Name: "gitlab.tools.prod.home.internal", Networks: prefix("10.87.0.17/16"),
		Groups: []string{"k8s-prod", "mg:service"}, PublicKey: pub, Lifetime: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	pcPEM, _ := pc.MarshalPEM()
	nebulaCfg, _ := yaml.Marshal(m{"pki": m{"disconnect_invalid": true}, "static_host_map": m{"10.87.0.1": []string{fmt.Sprintf("127.0.0.1:%d", lhPort)}},
		"lighthouse": m{"interval": 1, "hosts": []string{"10.87.0.1"}}, "listen": m{"host": "[::]", "port": 0},
		"punchy": m{"punch": true, "respond": true},
		"firewall": m{"outbound": []m{{"port": "any", "proto": "any", "host": "any"}},
			"inbound": []m{{"port": "443", "proto": "tcp", "group": "mg:member"}}}})
	_, port, _ := net.SplitHostPort(backend.Addr().String())
	var target uint16
	if _, err := fmt.Sscan(port, &target); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Backend: "127.0.0.1", Ports: []Port{{Protocol: "tcp", Port: 443, Target: target}}, Health: "127.0.0.1:0"}
	p := &Proxy{cfg: cfg, log: log, version: "test", now: time.Now, fwd: &overlayproxy.Forwarder{Log: log}, keys: keys, cert: pcPEM,
		bundle: &apiv1.ConfigBundle{NebulaConfig: nebulaCfg, CaBundle: caPEM}}
	if why := p.notReady(); why != "nebula does not run" {
		t.Errorf("before the start: %q", why)
	}
	if err := p.start(); err != nil {
		t.Fatal(err)
	}
	defer p.stop()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var conn net.Conn
	for {
		if conn, err = client.DialContext(ctx, "tcp", "10.87.0.17:443"); err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatalf("dial the proxy: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := io.WriteString(conn, "hello\n"); err != nil {
		t.Fatal(err)
	}
	got, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || got != "HELLO\n" {
		t.Fatalf("the answer through the proxy: %q, %v", got, err)
	}
	conn.Close()
	if why := p.notReady(); why != "" {
		t.Errorf("ready: %q", why)
	}
	srv := httptest.NewServer(p.healthHandler())
	defer srv.Close()
	if res, err := http.Get(srv.URL + "/readyz"); err != nil || res.StatusCode != http.StatusOK {
		t.Errorf("/readyz: %v %v", res, err)
	}
	// Another port: no listener.
	short, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if c, err := client.DialContext(short, "tcp", "10.87.0.17:22"); err == nil {
		c.Close()
		t.Error("port 22 is open")
	}
	// A reload with a new configuration (the same certificate).
	if err := p.reload(); err != nil {
		t.Errorf("reload: %v", err)
	}
}
