package runner

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/binary"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/DefinedNet/netlink/nl"
	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"
)

// attrMap parses attributes into a map by type (without the flags).
func attrMap(t *testing.T, b []byte) map[uint16][]syscall.NetlinkRouteAttr {
	t.Helper()
	as, err := nl.ParseRouteAttr(b)
	if err != nil {
		t.Fatal(err)
	}
	m := map[uint16][]syscall.NetlinkRouteAttr{}
	for _, a := range as {
		m[a.Attr.Type&nl.NLA_TYPE_MASK] = append(m[a.Attr.Type&nl.NLA_TYPE_MASK], a)
	}
	return m
}

func serialize(as []*nl.RtAttr) []byte {
	var out []byte
	for _, a := range as {
		out = append(out, a.Serialize()...)
	}
	return out
}

func TestDeviceSetAttrs(t *testing.T) {
	priv := [32]byte{1, 2, 3}
	p := wgbridge.Peer{PublicKey: [32]byte{9}, IP4: netip.MustParseAddr("10.99.1.2"), IP6: netip.MustParseAddr("fd99:0:0:1::2")}
	s := deviceSet{Name: "wg0", PrivateKey: &priv, ListenPort: 51820, Remove: [][32]byte{{7}}, Peers: []wgbridge.Peer{p}}
	m := attrMap(t, serialize(s.attrs()))
	if string(m[unix.WGDEVICE_A_IFNAME][0].Value) != "wg0\x00" {
		t.Fatalf("ifname %q", m[unix.WGDEVICE_A_IFNAME][0].Value)
	}
	if [32]byte(m[unix.WGDEVICE_A_PRIVATE_KEY][0].Value) != priv {
		t.Fatal("private key")
	}
	if binary.NativeEndian.Uint16(m[unix.WGDEVICE_A_LISTEN_PORT][0].Value) != 51820 {
		t.Fatal("port")
	}
	if m[unix.WGDEVICE_A_PEERS][0].Attr.Type&nl.NLA_F_NESTED == 0 {
		t.Fatal("peers not nested")
	}
	peers, err := nl.ParseRouteAttr(m[unix.WGDEVICE_A_PEERS][0].Value)
	if err != nil || len(peers) != 2 {
		t.Fatalf("peers %d %v", len(peers), err)
	}
	rm := attrMap(t, peers[0].Value)
	if rm[unix.WGPEER_A_PUBLIC_KEY][0].Value[0] != 7 ||
		binary.NativeEndian.Uint32(rm[unix.WGPEER_A_FLAGS][0].Value) != unix.WGPEER_F_REMOVE_ME ||
		len(rm[unix.WGPEER_A_ALLOWEDIPS]) != 0 {
		t.Fatalf("remove %v", rm)
	}
	pm := attrMap(t, peers[1].Value)
	if pm[unix.WGPEER_A_PUBLIC_KEY][0].Value[0] != 9 ||
		binary.NativeEndian.Uint32(pm[unix.WGPEER_A_FLAGS][0].Value) != unix.WGPEER_F_REPLACE_ALLOWEDIPS {
		t.Fatalf("peer %v", pm)
	}
	ips, err := nl.ParseRouteAttr(pm[unix.WGPEER_A_ALLOWEDIPS][0].Value)
	if err != nil || len(ips) != 2 {
		t.Fatalf("allowed ips %d %v", len(ips), err)
	}
	var got []netip.Prefix
	for _, ip := range ips {
		am := attrMap(t, ip.Value)
		a, _ := netip.AddrFromSlice(am[unix.WGALLOWEDIP_A_IPADDR][0].Value)
		fam := binary.NativeEndian.Uint16(am[unix.WGALLOWEDIP_A_FAMILY][0].Value)
		if (fam == unix.AF_INET) != a.Is4() {
			t.Fatalf("family %d for %s", fam, a)
		}
		got = append(got, netip.PrefixFrom(a, int(am[unix.WGALLOWEDIP_A_CIDR_MASK][0].Value[0])))
	}
	if got[0].String() != "10.99.1.2/32" || got[1].String() != "fd99:0:0:1::2/128" {
		t.Fatalf("allowed ips %v", got)
	}

	// Only the name: no peers attribute (a WG_CMD_SET_DEVICE without a change of the peers).
	if m := attrMap(t, serialize(deviceSet{Name: "wg0"}.attrs())); len(m) != 1 {
		t.Fatalf("empty set %v", m)
	}
}

func TestParseDevice(t *testing.T) {
	peer := func(k byte, sec int64, rx uint64) *nl.RtAttr {
		p := nl.NewRtAttr(nested, nil)
		p.AddRtAttr(unix.WGPEER_A_PUBLIC_KEY, append([]byte{k}, make([]byte, 31)...))
		ts := make([]byte, 16)
		binary.NativeEndian.PutUint64(ts, uint64(sec))
		p.AddRtAttr(unix.WGPEER_A_LAST_HANDSHAKE_TIME, ts)
		p.AddRtAttr(unix.WGPEER_A_RX_BYTES, binary.NativeEndian.AppendUint64(nil, rx))
		p.AddRtAttr(unix.WGPEER_A_TX_BYTES, binary.NativeEndian.AppendUint64(nil, 5))
		return p
	}
	msg := func(ps ...*nl.RtAttr) []byte {
		out := (&nl.Genlmsg{Command: unix.WG_CMD_GET_DEVICE, Version: 1}).Serialize()
		out = append(out, nl.NewRtAttr(unix.WGDEVICE_A_IFNAME, nl.ZeroTerminated("wg0")).Serialize()...)
		peers := nl.NewRtAttr(unix.WGDEVICE_A_PEERS|nested, nil)
		for _, p := range ps {
			peers.AddChild(p)
		}
		return append(out, peers.Serialize()...)
	}
	// Two messages: a dump with many peers comes in parts.
	got, err := parseDevice([][]byte{msg(peer(1, 1700000000, 10)), msg(peer(2, 0, 0))})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].PublicKey[0] != 1 || got[0].Handshake != time.Unix(1700000000, 0) || got[0].Rx != 10 ||
		got[0].Tx != 5 || got[1].PublicKey[0] != 2 || !got[1].Handshake.IsZero() {
		t.Fatalf("%+v", got)
	}
	// A peer without a key, a short handshake time and a short message are errors.
	bad := nl.NewRtAttr(nested, nil)
	bad.AddRtAttr(unix.WGPEER_A_RX_BYTES, make([]byte, 8))
	if _, err := parseDevice([][]byte{msg(bad)}); err == nil {
		t.Fatal("a peer without a key")
	}
	short := nl.NewRtAttr(nested, nil)
	short.AddRtAttr(unix.WGPEER_A_PUBLIC_KEY, make([]byte, 32))
	short.AddRtAttr(unix.WGPEER_A_LAST_HANDSHAKE_TIME, make([]byte, 8))
	if _, err := parseDevice([][]byte{msg(short)}); err == nil {
		t.Fatal("a short handshake time")
	}
	if _, err := parseDevice([][]byte{{1}}); err == nil {
		t.Fatal("a short message")
	}
}

func TestDiff(t *testing.T) {
	a, b, c := [32]byte{1}, [32]byte{2}, [32]byte{3}
	s := diff("wg0", []PeerStatus{{PublicKey: a}, {PublicKey: b}}, []wgbridge.Peer{{PublicKey: b}, {PublicKey: c}})
	if len(s.Remove) != 1 || s.Remove[0] != a || len(s.Peers) != 2 || s.PrivateKey != nil || s.ListenPort != 0 {
		t.Fatalf("%+v", s)
	}
	// No peers wanted: all go.
	if s := diff("wg0", []PeerStatus{{PublicKey: a}}, nil); len(s.Remove) != 1 || len(s.Peers) != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestHostLinkName(t *testing.T) {
	n := hostLinkName("wgb_0123456789abcdef0123456789abcdef")
	if len(n) > 15 || n == hostLinkName("wgb_other") || n[:4] != "mgwg" {
		t.Fatalf("%q", n)
	}
}

func TestSamePeerless(t *testing.T) {
	c := &apiv1.WireGuardBridgeConfig{BridgeId: "wgb_x", ListenPort: 51820, Pools: []string{"10.99.0.0/24", "fd99::/64"},
		Peers: []*apiv1.WireGuardPeerConfig{{Id: "wgp_1"}, {Id: "wgp_2"}}}
	a, _ := proto.Marshal(c)
	c2 := proto.Clone(c).(*apiv1.WireGuardBridgeConfig)
	c2.Peers = c2.Peers[:1]
	b, _ := proto.Marshal(c2)
	if !samePeerless(a, b) {
		t.Fatal("only the peers changed")
	}
	c2.ListenPort++
	b, _ = proto.Marshal(c2)
	if samePeerless(a, b) {
		t.Fatal("the port changed")
	}
	if samePeerless(a, []byte{0xff}) {
		t.Fatal("a bad file")
	}
}

func TestKeys(t *testing.T) {
	sk, err := ecdh.X25519().GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "wireguard.key")
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(sk.Bytes())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	priv, err := readKey(path, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &wgbridge.Bridge{ID: "wgb_x", PublicKey: base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes())}
	if err := checkKey(b, priv); err != nil {
		t.Fatal(err)
	}
	b.PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 31)) + "A="
	if err := checkKey(b, priv); err == nil {
		t.Fatal("another key in the state")
	}
	b.PublicKey = ""
	if err := checkKey(b, priv); err == nil {
		t.Fatal("no key in the state")
	}
	for _, bad := range []string{"", "AAAA", base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readKey(path, nil, nil); err == nil {
			t.Fatalf("bad key %q", bad)
		}
	}
	if _, err := readKey(path+".enc", nil, nil); err == nil {
		t.Fatal("an encrypted key without a wrapping key")
	}
}
