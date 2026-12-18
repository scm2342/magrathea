package runner

import (
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"net/netip"
	"slices"
	"time"

	"github.com/DefinedNet/netlink"
	"github.com/DefinedNet/netlink/nl"
	"golang.org/x/sys/unix"
)

// The generic netlink interface of the WireGuard of the kernel (include/uapi/linux/wireguard.h). The constants are in
// golang.org/x/sys/unix; the messages are made here, without a new module (plan 58 §9).
const (
	wgGenlName    = "wireguard"
	wgGenlVersion = 1
	nested        = int(nl.NLA_F_NESTED)
)

// deviceSet is one WG_CMD_SET_DEVICE: the settings of the device and the change of the peers.
type deviceSet struct {
	Name       string
	PrivateKey *[32]byte // nil: no change
	ListenPort uint16    // 0: no change
	Remove     [][32]byte
	Peers      []wgbridge.Peer // added or updated; their allowed IPs replace the old ones (the session stays)
}

// attrs returns the attributes of the message (after the generic netlink header).
func (s deviceSet) attrs() []*nl.RtAttr {
	out := []*nl.RtAttr{nl.NewRtAttr(unix.WGDEVICE_A_IFNAME, nl.ZeroTerminated(s.Name))}
	if s.PrivateKey != nil {
		out = append(out, nl.NewRtAttr(unix.WGDEVICE_A_PRIVATE_KEY, s.PrivateKey[:]))
	}
	if s.ListenPort != 0 {
		out = append(out, nl.NewRtAttr(unix.WGDEVICE_A_LISTEN_PORT, nl.Uint16Attr(s.ListenPort)))
	}
	if len(s.Remove) == 0 && len(s.Peers) == 0 {
		return out
	}
	peers := nl.NewRtAttr(unix.WGDEVICE_A_PEERS|nested, nil)
	for _, k := range s.Remove {
		p := peers.AddRtAttr(nested, nil)
		p.AddRtAttr(unix.WGPEER_A_PUBLIC_KEY, slices.Clone(k[:]))
		p.AddRtAttr(unix.WGPEER_A_FLAGS, nl.Uint32Attr(unix.WGPEER_F_REMOVE_ME))
	}
	for _, peer := range s.Peers {
		p := peers.AddRtAttr(nested, nil)
		p.AddRtAttr(unix.WGPEER_A_PUBLIC_KEY, slices.Clone(peer.PublicKey[:]))
		p.AddRtAttr(unix.WGPEER_A_FLAGS, nl.Uint32Attr(unix.WGPEER_F_REPLACE_ALLOWEDIPS))
		ips := p.AddRtAttr(unix.WGPEER_A_ALLOWEDIPS|nested, nil)
		for _, a := range []netip.Addr{peer.IP4, peer.IP6} {
			ip := ips.AddRtAttr(nested, nil)
			fam := uint16(unix.AF_INET)
			if a.Is6() {
				fam = unix.AF_INET6
			}
			ip.AddRtAttr(unix.WGALLOWEDIP_A_FAMILY, nl.Uint16Attr(fam))
			ip.AddRtAttr(unix.WGALLOWEDIP_A_IPADDR, a.AsSlice())
			ip.AddRtAttr(unix.WGALLOWEDIP_A_CIDR_MASK, nl.Uint8Attr(uint8(a.BitLen())))
		}
	}
	return append(out, peers)
}

// PeerStatus is the state of one peer in the device: its last handshake and its bytes.
type PeerStatus struct {
	PublicKey [32]byte
	Handshake time.Time // zero: none
	Rx, Tx    uint64
}

// parseDevice reads the messages of a WG_CMD_GET_DEVICE dump (each with the generic netlink header). A dump with many
// peers comes in more than one message.
func parseDevice(msgs [][]byte) ([]PeerStatus, error) {
	var out []PeerStatus
	for _, m := range msgs {
		if len(m) < nl.SizeofGenlmsg {
			return nil, errors.New("wireguard: a short message")
		}
		attrs, err := nl.ParseRouteAttr(m[nl.SizeofGenlmsg:])
		if err != nil {
			return nil, fmt.Errorf("wireguard: %w", err)
		}
		for _, a := range attrs {
			if a.Attr.Type&nl.NLA_TYPE_MASK != unix.WGDEVICE_A_PEERS {
				continue
			}
			peers, err := nl.ParseRouteAttr(a.Value)
			if err != nil {
				return nil, fmt.Errorf("wireguard: the peers: %w", err)
			}
			for _, p := range peers {
				ps, err := parsePeer(p.Value)
				if err != nil {
					return nil, err
				}
				out = append(out, ps)
			}
		}
	}
	return out, nil
}

func parsePeer(b []byte) (PeerStatus, error) {
	var ps PeerStatus
	attrs, err := nl.ParseRouteAttr(b)
	if err != nil {
		return ps, fmt.Errorf("wireguard: a peer: %w", err)
	}
	key := false
	for _, a := range attrs {
		switch a.Attr.Type & nl.NLA_TYPE_MASK {
		case unix.WGPEER_A_PUBLIC_KEY:
			if len(a.Value) != 32 {
				return ps, errors.New("wireguard: a peer key is not 32 bytes")
			}
			copy(ps.PublicKey[:], a.Value)
			key = true
		case unix.WGPEER_A_LAST_HANDSHAKE_TIME: // struct __kernel_timespec
			if len(a.Value) != 16 {
				return ps, errors.New("wireguard: a handshake time is not 16 bytes")
			}
			sec := int64(binary.NativeEndian.Uint64(a.Value[:8]))
			nsec := int64(binary.NativeEndian.Uint64(a.Value[8:]))
			if sec != 0 || nsec != 0 {
				ps.Handshake = time.Unix(sec, nsec)
			}
		case unix.WGPEER_A_RX_BYTES:
			if len(a.Value) == 8 {
				ps.Rx = binary.NativeEndian.Uint64(a.Value)
			}
		case unix.WGPEER_A_TX_BYTES:
			if len(a.Value) == 8 {
				ps.Tx = binary.NativeEndian.Uint64(a.Value)
			}
		}
	}
	if !key {
		return ps, errors.New("wireguard: a peer without a key")
	}
	return ps, nil
}

// diff returns the change from the peers in the device (have) to the peers of the configuration (want): the bridge
// removes the peers that are not in want, and sets all peers of want again (the same key keeps its session).
func diff(name string, have []PeerStatus, want []wgbridge.Peer) deviceSet {
	s := deviceSet{Name: name, Peers: want}
	keep := map[[32]byte]bool{}
	for _, p := range want {
		keep[p.PublicKey] = true
	}
	for _, h := range have {
		if !keep[h.PublicKey] {
			s.Remove = append(s.Remove, h.PublicKey)
		}
	}
	return s
}

// wgFamily returns the ID of the generic netlink family of WireGuard in the namespace of the thread.
func wgFamily() (uint16, error) {
	f, err := netlink.GenlFamilyGet(wgGenlName)
	if err != nil {
		return 0, fmt.Errorf("wireguard: the netlink family (is the module wireguard there?): %w", err)
	}
	return f.ID, nil
}

// setDevice sends one WG_CMD_SET_DEVICE. It runs on the thread of the namespace of the device.
func setDevice(s deviceSet) error {
	fam, err := wgFamily()
	if err != nil {
		return err
	}
	req := nl.NewNetlinkRequest(int(fam), unix.NLM_F_ACK)
	req.AddData(&nl.Genlmsg{Command: unix.WG_CMD_SET_DEVICE, Version: wgGenlVersion})
	for _, a := range s.attrs() {
		req.AddData(a)
	}
	if _, err := req.Execute(unix.NETLINK_GENERIC, 0); err != nil {
		return fmt.Errorf("wireguard: set %s: %w", s.Name, err)
	}
	return nil
}

// getDevice returns the peers of the device. It runs on the thread of the namespace of the device.
func getDevice(name string) ([]PeerStatus, error) {
	fam, err := wgFamily()
	if err != nil {
		return nil, err
	}
	req := nl.NewNetlinkRequest(int(fam), unix.NLM_F_DUMP)
	req.AddData(&nl.Genlmsg{Command: unix.WG_CMD_GET_DEVICE, Version: wgGenlVersion})
	req.AddData(nl.NewRtAttr(unix.WGDEVICE_A_IFNAME, nl.ZeroTerminated(name)))
	msgs, err := req.Execute(unix.NETLINK_GENERIC, 0)
	if err != nil {
		return nil, fmt.Errorf("wireguard: get %s: %w", name, err)
	}
	return parseDevice(msgs)
}
