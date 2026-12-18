package wgbridge

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/gateway"
	"google.golang.org/protobuf/proto"
)

func wgKey(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }

const identity = `pki:
  disconnect_invalid: true
static_host_map:
  10.87.0.1:
    - vpn.example.com:4242
lighthouse:
  am_lighthouse: false
  interval: 60
  hosts:
    - 10.87.0.1
listen:
  host: '[::]'
  port: 0
punchy:
  punch: true
  respond: true
firewall:
  outbound:
    - port: "22"
      proto: tcp
      host: laptop.alice.home.internal
      local_cidr: 10.99.0.2/32
  inbound:
    - proto: icmp
      host: laptop.alice.home.internal
      local_cidr: 10.99.0.0/24
`

func config() *apiv1.WireGuardBridgeConfig {
	return &apiv1.WireGuardBridgeConfig{BridgeId: "wgb_1", Name: "home", ListenPort: 51820, PublicKey: wgKey(9),
		Pools: []string{"10.99.0.0/24", "fd99::/64"}, NebulaConfig: []byte(identity), Ip4: "10.87.0.40", Ip6: "fd00::40",
		Peers: []*apiv1.WireGuardPeerConfig{
			{Id: "wgp_1", Name: "phone.alice.home.internal", PublicKey: wgKey(1), Ip4: "10.99.0.2", Ip6: "fd99::2", EndMs: 100,
				DnsRecords: []uint32{0, 1}},
			{Id: "wgp_2", Name: "tab.alice.home.internal", PublicKey: wgKey(2), Ip4: "10.99.0.3", Ip6: "fd99::3", EndMs: 200,
				DnsRecords: []uint32{1}},
		},
		Dns: &apiv1.ZoneView{Zone: "home.internal", Records: []*apiv1.ZoneRecord{
			{Name: "laptop.alice.home.internal", Type: "A", Value: "10.87.0.2", TtlS: 60},
			{Name: "phone.alice.home.internal", Type: "A", Value: "10.99.0.2", TtlS: 60}}}}
}

// TestParse (plan 58 §8): the agent refuses a peer outside the pools, two peers with one key or address, a peer with
// the key of the bridge, and a rule of the identity without the address of a peer.
func TestParse(t *testing.T) {
	b, err := Parse(config())
	if err != nil {
		t.Fatal(err)
	}
	if b.DNS4.String() != "10.99.0.1" || b.DNS6.String() != "fd99::1" || len(b.Peers) != 2 || b.ListenPort != 51820 {
		t.Errorf("bridge: %+v", b)
	}
	for name, edit := range map[string]func(c *apiv1.WireGuardBridgeConfig){
		"a peer outside the pool":   func(c *apiv1.WireGuardBridgeConfig) { c.Peers[0].Ip4 = "10.98.0.2" },
		"a peer on the DNS address": func(c *apiv1.WireGuardBridgeConfig) { c.Peers[0].Ip6 = "fd99::1" },
		"two peers with one key":    func(c *apiv1.WireGuardBridgeConfig) { c.Peers[1].PublicKey = wgKey(1) },
		"a peer with the bridge key": func(c *apiv1.WireGuardBridgeConfig) {
			c.Peers[1].PublicKey = wgKey(9)
		},
		"two peers with one address":    func(c *apiv1.WireGuardBridgeConfig) { c.Peers[1].Ip4 = "10.99.0.2" },
		"a zero key":                    func(c *apiv1.WireGuardBridgeConfig) { c.Peers[0].PublicKey = wgKey(0) },
		"a pool of another size":        func(c *apiv1.WireGuardBridgeConfig) { c.Pools[0] = "10.99.0.0/16" },
		"no port":                       func(c *apiv1.WireGuardBridgeConfig) { c.ListenPort = 0 },
		"a DNS index outside the view":  func(c *apiv1.WireGuardBridgeConfig) { c.Peers[0].DnsRecords = []uint32{2} },
		"a DNS record outside the zone": func(c *apiv1.WireGuardBridgeConfig) { c.Dns.Records[0].Name = "x.example.org" },
		"a DNS record of another type":  func(c *apiv1.WireGuardBridgeConfig) { c.Dns.Records[0].Type = "TXT" },
		"a rule without a peer": func(c *apiv1.WireGuardBridgeConfig) {
			c.NebulaConfig = []byte(strings.Replace(identity, "      local_cidr: 10.99.0.2/32\n", "", 1))
		},
		"a rule with local_cidr any": func(c *apiv1.WireGuardBridgeConfig) {
			c.NebulaConfig = []byte(strings.Replace(identity, "local_cidr: 10.99.0.2/32", "local_cidr: any", 1))
		},
		"a rule outside the pools": func(c *apiv1.WireGuardBridgeConfig) {
			c.NebulaConfig = []byte(strings.Replace(identity, "local_cidr: 10.99.0.2/32", "local_cidr: 10.87.0.0/16", 1))
		},
	} {
		c := proto.Clone(config()).(*apiv1.WireGuardBridgeConfig)
		edit(c)
		if _, err := Parse(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestLive: the bridge removes a peer at its end itself.
func TestLive(t *testing.T) {
	b, err := Parse(config())
	if err != nil {
		t.Fatal(err)
	}
	if l := b.Live(150); len(l) != 1 || l[0].ID != "wgp_2" {
		t.Errorf("live at 150: %+v", l)
	}
	if b.NextEnd(50) != 100 || b.NextEnd(150) != 200 || b.NextEnd(200) != 0 {
		t.Errorf("next end: %d %d %d", b.NextEnd(50), b.NextEnd(150), b.NextEnd(200))
	}
}

// TestScript (plan 58 §3, question 497): the rules of the namespace are fail closed.
func TestScript(t *testing.T) {
	b, err := Parse(config())
	if err != nil {
		t.Fatal(err)
	}
	s := b.Script()
	for _, want := range []string{
		`iifname "wg0" ip daddr 10.99.0.1 udp dport 53 accept`,
		`iifname "wg0" ip6 daddr fd99::1 tcp dport 53 accept`,
		`iifname "wg0" counter drop`,
		"type filter hook forward priority filter; policy drop;",
		`iifname "wg0" oifname "mgwg0" ip saddr 10.99.0.0/24 accept`,
		`iifname "mgwg0" oifname "wg0" ip6 daddr fd99::/64 accept`,
		`oifname "wg0" counter drop`,
		// The namespace itself sends nothing into the overlay (only ICMP errors of the forwarding), and takes in
		// nothing new from it.
		`oifname "mgwg0" ct state related accept`,
		`oifname "mgwg0" counter drop`,
		`iifname "mgwg0" ct state established,related accept`,
		`iifname "mgwg0" counter drop`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script without %q:\n%s", want, s)
		}
	}
	for _, bad := range []string{"veth", `iifname "wg0" oifname "wg0"`} {
		if strings.Contains(s, bad) {
			t.Errorf("script with %q:\n%s", bad, s)
		}
	}
}

// TestModeAllows (ADR-0090, plan 54): the bridges run only in the firewall mode managed, with a current status.
func TestModeAllows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, gateway.StatusFile)
	now := time.Now()
	if ok, _ := ModeAllows(path, now); ok {
		t.Fatal("no status file")
	}
	for _, c := range []struct {
		mode string
		age  time.Duration
		want bool
	}{{"", 0, true}, {gateway.ModeManaged, 0, true}, {gateway.ModeProtect, 0, false}, {gateway.ModeOff, 0, false},
		{gateway.ModeManaged, time.Hour, false}} {
		b, _ := json.Marshal(gateway.Status{Mode: c.mode, Time: now.Add(-c.age)})
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		if ok, reason := ModeAllows(path, now); ok != c.want {
			t.Errorf("mode %q age %s: %v (%s)", c.mode, c.age, ok, reason)
		}
	}
}

// TestRunAllows (ADR-0066, plan 58 §11 d): while the user disconnected the device, no bridge runs; else the mode
// decides.
func TestRunAllows(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, gateway.StatusFile)
	now := time.Now()
	b, _ := json.Marshal(gateway.Status{Mode: gateway.ModeManaged, Time: now})
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, reason := RunAllows(dir, path, now); !ok {
		t.Fatalf("connected, mode managed: %s", reason)
	}
	if err := os.WriteFile(filepath.Join(dir, DisconnectedFile), []byte(`{"since_ms":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, reason := RunAllows(dir, path, now); ok || !strings.Contains(reason, "disconnected") {
		t.Errorf("disconnected: %v %q", ok, reason)
	}
	// A server node has no switch of a user: no data directory, and a file "disconnected" in the working directory
	// does not count.
	t.Chdir(dir)
	if ok, reason := RunAllows("", path, now); !ok {
		t.Errorf("a server node: %s", reason)
	}
}

// TestViews (plan 58 §5): each live peer has its view under both addresses.
func TestViews(t *testing.T) {
	b, err := Parse(config())
	if err != nil {
		t.Fatal(err)
	}
	v := b.Views(50)
	if len(v) != 4 || len(v[netip.MustParseAddr("10.99.0.2")]) != 2 || len(v[netip.MustParseAddr("fd99::3")]) != 1 ||
		v[netip.MustParseAddr("fd99::3")][0].Name != "phone.alice.home.internal" {
		t.Errorf("views at 50: %v", v)
	}
	if v := b.Views(150); len(v) != 2 || v[netip.MustParseAddr("10.99.0.2")] != nil {
		t.Errorf("views at 150 (the first peer ended): %v", v)
	}
}

// TestReadStatus (plan 58 §6): the agent reads the status file of a bridge; a file of another bridge, a bad ID or a
// file that is too large is refused.
func TestReadStatus(t *testing.T) {
	dir := t.TempDir()
	const id = "wgb_01"
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(id+".json", `{"bridge_id":"wgb_01","time_ms":5,"peers":[{"id":"wgp_1","handshake_ms":4,"rx":1,"tx":2}]}`)
	s, err := ReadStatus(dir, id)
	if err != nil || s.TimeMs != 5 || len(s.Peers) != 1 || s.Peers[0].ID != "wgp_1" || s.Peers[0].HandshakeMs != 4 {
		t.Fatalf("status: %+v %v", s, err)
	}
	write("wgb_02.json", `{"bridge_id":"wgb_01","time_ms":5}`)
	if _, err := ReadStatus(dir, "wgb_02"); err == nil {
		t.Error("the status of another bridge")
	}
	if _, err := ReadStatus(dir, "../x"); err == nil {
		t.Error("a bad bridge ID")
	}
	write("wgb_03.json", `{"bridge_id":"wgb_03","peers":[`+strings.Repeat(`{"id":"wgp_1"},`, 10000)+`{}]}`)
	if _, err := ReadStatus(dir, "wgb_03"); err == nil {
		t.Error("a status file that is too large")
	}
}

// TestRevokedKeys (S-412): the bridge leaves out a peer whose key a node revoked locally.
func TestRevokedKeys(t *testing.T) {
	c := proto.Clone(config()).(*apiv1.WireGuardBridgeConfig)
	c.RevokedKeys = []string{c.Peers[0].PublicKey, "not a key"}
	b, err := Parse(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Peers) != 1 || b.Peers[0].ID != c.Peers[1].Id {
		t.Errorf("the peers with a revoked key: %+v", b.Peers)
	}
}
