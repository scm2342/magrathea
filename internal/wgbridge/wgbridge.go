// Package wgbridge is the data plane of a WireGuard bridge on its host (plan 58 §3, §9, ADR-0090): the check of the
// configuration from the bundle, and the nftables rules in the network namespace of the bridge. The host runs each
// bridge in its own namespace: only lo, the WireGuard device and the Nebula device of the bridge identity are in it.
package wgbridge

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/nebulacfg"
	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/zone"
)

// The devices in the namespace of a bridge.
const (
	WireGuardDev = "wg0"   // the WireGuard device (made in the namespace of the host, then moved)
	NebulaDev    = "mgwg0" // the Nebula device of the bridge identity
	Table        = "magrathea_wg"
)

// Bridge is a checked configuration of one bridge.
type Bridge struct {
	ID, Name     string
	ListenPort   uint16
	Pool4, Pool6 netip.Prefix
	DNS4, DNS6   netip.Addr // the first address of each pool: the DNS of the bridge
	Nebula       *nebulacfg.Config
	NebulaYAML   []byte
	PublicKey    string // the recorded WireGuard key of the bridge
	NebulaPubkey []byte // the recorded Nebula key of the identity
	DNSForward   bool
	Zone         string // the overlay zone of the DNS of the bridge ("": no DNS view)
	Peers        []Peer
}

// Peer is one WireGuard peer of a bridge.
type Peer struct {
	ID, Name  string
	PublicKey [32]byte
	IP4, IP6  netip.Addr
	EndMs     int64
	DNS       []zone.Record // the DNS view of the peer (plan 58 §5)
}

// Parse checks the configuration of a bridge from the bundle. The values go into netlink, nftables and the Nebula
// configuration: the check is strict. A peer outside the pools, two peers with one key or one address, a peer with
// the key of the bridge, and a rule of the identity without the address of a peer are refused (plan 58 §8).
func Parse(c *apiv1.WireGuardBridgeConfig) (*Bridge, error) {
	b := &Bridge{ID: c.GetBridgeId(), Name: c.GetName(), PublicKey: c.GetPublicKey(), NebulaPubkey: c.GetNebulaPubkey(),
		DNSForward: c.GetDnsForward(), NebulaYAML: c.GetNebulaConfig()}
	if !ValidID(b.ID) {
		return nil, fmt.Errorf("wireguard bridge: ID %q", b.ID)
	}
	if c.GetListenPort() == 0 || c.GetListenPort() > 65535 {
		return nil, fmt.Errorf("wireguard bridge %s: port %d", b.ID, c.GetListenPort())
	}
	b.ListenPort = uint16(c.GetListenPort())
	if len(c.GetPools()) != 2 {
		return nil, fmt.Errorf("wireguard bridge %s: %d pools", b.ID, len(c.GetPools()))
	}
	var err4, err6 error
	b.Pool4, err4 = netip.ParsePrefix(c.GetPools()[0])
	b.Pool6, err6 = netip.ParsePrefix(c.GetPools()[1])
	if err4 != nil || err6 != nil || !b.Pool4.Addr().Is4() || b.Pool4.Bits() != 24 || b.Pool4 != b.Pool4.Masked() ||
		!b.Pool6.Addr().Is6() || b.Pool6.Addr().Is4In6() || b.Pool6.Bits() != 64 || b.Pool6 != b.Pool6.Masked() {
		return nil, fmt.Errorf("wireguard bridge %s: pools %v", b.ID, c.GetPools())
	}
	b.DNS4, b.DNS6 = b.Pool4.Addr().Next(), b.Pool6.Addr().Next()
	if b.PublicKey != "" {
		if _, err := key(b.PublicKey); err != nil {
			return nil, fmt.Errorf("wireguard bridge %s: %w", b.ID, err)
		}
	}
	cfg, err := nebulacfg.Parse(c.GetNebulaConfig())
	if err != nil {
		return nil, fmt.Errorf("wireguard bridge %s: %w", b.ID, err)
	}
	if err := cfg.CheckDevice(); err != nil {
		return nil, fmt.Errorf("wireguard bridge %s: %w", b.ID, err)
	}
	hc := &policy.HostConfig{}
	hc.Firewall = cfg.Firewall
	if err := policy.CheckBridge(hc, []netip.Prefix{b.Pool4, b.Pool6}); err != nil {
		return nil, fmt.Errorf("wireguard bridge %s: %w", b.ID, err)
	}
	b.Nebula = cfg
	var recs []zone.Record
	if v := c.GetDns(); v != nil {
		if !zone.ValidName(v.GetZone()) {
			return nil, fmt.Errorf("wireguard bridge %s: DNS zone %q", b.ID, v.GetZone())
		}
		b.Zone = v.GetZone()
		for _, r := range v.GetRecords() {
			zr := zone.Record{Name: r.GetName(), Type: r.GetType(), Value: r.GetValue(), TTL: r.GetTtlS()}
			if err := zone.CheckRecord(b.Zone, zr); err != nil {
				return nil, fmt.Errorf("wireguard bridge %s: %w", b.ID, err)
			}
			recs = append(recs, zr)
		}
	}
	keys, addrs := map[[32]byte]bool{}, map[netip.Addr]bool{}
	if b.PublicKey != "" {
		k, _ := key(b.PublicKey)
		keys[k] = true
	}
	for _, p := range c.GetPeers() {
		if slices.Contains(c.GetRevokedKeys(), p.GetPublicKey()) {
			continue // S-412: a node revoked the peer locally (without quorum)
		}
		k, err := key(p.GetPublicKey())
		if err != nil {
			return nil, fmt.Errorf("wireguard bridge %s: peer %s: %w", b.ID, p.GetId(), err)
		}
		a4, err4 := netip.ParseAddr(p.GetIp4())
		a6, err6 := netip.ParseAddr(p.GetIp6())
		switch {
		case err4 != nil || err6 != nil || !b.Pool4.Contains(a4) || !b.Pool6.Contains(a6) || a4 == b.DNS4 ||
			a6 == b.DNS6 || a4 == b.Pool4.Addr() || a6 == b.Pool6.Addr() || !a4.Is4() || a6.Is4In6():
			return nil, fmt.Errorf("wireguard bridge %s: peer %s: addresses %q %q outside the pools", b.ID, p.GetId(),
				p.GetIp4(), p.GetIp6())
		case keys[k]:
			return nil, fmt.Errorf("wireguard bridge %s: peer %s: the key is in use", b.ID, p.GetId())
		case addrs[a4] || addrs[a6]:
			return nil, fmt.Errorf("wireguard bridge %s: peer %s: the address is in use", b.ID, p.GetId())
		}
		keys[k], addrs[a4], addrs[a6] = true, true, true
		peer := Peer{ID: p.GetId(), Name: p.GetName(), PublicKey: k, IP4: a4, IP6: a6, EndMs: p.GetEndMs()}
		for _, i := range p.GetDnsRecords() {
			if int(i) >= len(recs) {
				return nil, fmt.Errorf("wireguard bridge %s: peer %s: DNS record %d of %d", b.ID, p.GetId(), i, len(recs))
			}
			peer.DNS = append(peer.DNS, recs[i])
		}
		b.Peers = append(b.Peers, peer)
	}
	return b, nil
}

// ValidID reports whether id is the ID of a bridge that can be a file name and a unit argument.
func ValidID(id string) bool {
	if !strings.HasPrefix(id, IDPrefix) || len(id) <= len(IDPrefix) || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// key decodes a WireGuard public key: 32 bytes in standard base64, not zero.
func key(s string) ([32]byte, error) {
	var k [32]byte
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 || base64.StdEncoding.EncodeToString(b) != s || bytes.Equal(b, k[:]) {
		return k, fmt.Errorf("WireGuard key %q", s)
	}
	copy(k[:], b)
	return k, nil
}

// Live returns the peers that are valid at the time nowMs: the bridge removes a peer at its end itself, also when no
// server node is reachable (plan 58 §6).
func (b *Bridge) Live(nowMs int64) []Peer {
	return slices.DeleteFunc(slices.Clone(b.Peers), func(p Peer) bool { return p.EndMs <= nowMs })
}

// Views returns the DNS view of each live peer at nowMs, under both its addresses (plan 58 §5).
func (b *Bridge) Views(nowMs int64) map[netip.Addr][]zone.Record {
	out := map[netip.Addr][]zone.Record{}
	for _, p := range b.Live(nowMs) {
		out[p.IP4], out[p.IP6] = p.DNS, p.DNS
	}
	return out
}

// NextEnd returns the next end of a live peer after nowMs (0: none): the bridge applies its peers again then.
func (b *Bridge) NextEnd(nowMs int64) int64 {
	var next int64
	for _, p := range b.Peers {
		if p.EndMs > nowMs && (next == 0 || p.EndMs < next) {
			next = p.EndMs
		}
	}
	return next
}

// Script returns the nftables rules of the namespace of the bridge (plan 58 §3, question 497): fail closed. From the
// WireGuard device only to the Nebula device of the identity (with a source address in the pools) and to the DNS of
// the bridge (UDP and TCP port 53, ICMP echo); into the WireGuard device only from the Nebula device (to the pools)
// and the answers of the DNS. Nothing between two peers. The namespace itself sends nothing into the overlay (only the
// ICMP errors of the forwarding) and takes in nothing new from it. The underlay sockets (of Nebula and of wg0) are in
// the namespace of the host: these rules do not see them.
func (b *Bridge) Script() string {
	wg, nb := `"`+WireGuardDev+`"`, `"`+NebulaDev+`"`
	var s strings.Builder
	fmt.Fprintf(&s, "table inet %s\ndelete table inet %s\ntable inet %s {\n", Table, Table, Table)
	s.WriteString("\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n")
	for _, d := range []struct{ fam, addr, icmp string }{{"ip", b.DNS4.String(), "icmp type echo-request"},
		{"ip6", b.DNS6.String(), "icmpv6 type echo-request"}} {
		fmt.Fprintf(&s, "\t\tiifname %s %s daddr %s udp dport 53 accept\n", wg, d.fam, d.addr)
		fmt.Fprintf(&s, "\t\tiifname %s %s daddr %s tcp dport 53 accept\n", wg, d.fam, d.addr)
		fmt.Fprintf(&s, "\t\tiifname %s %s daddr %s %s accept\n", wg, d.fam, d.addr, d.icmp)
	}
	// Neighbor discovery is not necessary: WireGuard and tun are layer 3 devices without it.
	fmt.Fprintf(&s, "\t\tiifname %s counter drop\n", wg)
	fmt.Fprintf(&s, "\t\tiifname %s ct state established,related accept\n", nb)
	fmt.Fprintf(&s, "\t\tiifname %s counter drop\n", nb)
	s.WriteString("\t}\n")
	s.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n")
	fmt.Fprintf(&s, "\t\tiifname %s oifname %s ip saddr %s accept\n", wg, nb, b.Pool4)
	fmt.Fprintf(&s, "\t\tiifname %s oifname %s ip6 saddr %s accept\n", wg, nb, b.Pool6)
	fmt.Fprintf(&s, "\t\tiifname %s oifname %s ip daddr %s accept\n", nb, wg, b.Pool4)
	fmt.Fprintf(&s, "\t\tiifname %s oifname %s ip6 daddr %s accept\n", nb, wg, b.Pool6)
	s.WriteString("\t\tcounter drop\n\t}\n")
	s.WriteString("\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n")
	for _, d := range []struct{ fam, addr string }{{"ip", b.DNS4.String()}, {"ip6", b.DNS6.String()}} {
		fmt.Fprintf(&s, "\t\toifname %s %s saddr %s udp sport 53 accept\n", wg, d.fam, d.addr)
		fmt.Fprintf(&s, "\t\toifname %s %s saddr %s tcp sport 53 accept\n", wg, d.fam, d.addr)
		fmt.Fprintf(&s, "\t\toifname %s %s saddr %s ct state established,related accept\n", wg, d.fam, d.addr)
	}
	fmt.Fprintf(&s, "\t\toifname %s counter drop\n", wg)
	fmt.Fprintf(&s, "\t\toifname %s ct state related accept\n", nb)
	fmt.Fprintf(&s, "\t\toifname %s counter drop\n", nb)
	s.WriteString("\t}\n}\n")
	return s.String()
}
