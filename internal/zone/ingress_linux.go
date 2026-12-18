package zone

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// ingressConn returns the UDP socket of the stub (listenOn). On Linux it takes only the packets that came in on the
// Nebula interface or on loopback (S-291, SR-2026-12-13): the host accepts a packet for its overlay address on each
// interface (the weak host model), and with a loose rp_filter a host of the local network can send a query with a
// spoofed overlay source; the stub would send the forwarded answer to that device. SO_BINDTODEVICE is not usable: the
// queries of the host itself (systemd-resolved) come in on loopback. Without an interface name: each packet.
func ingressConn(pc net.PacketConn, dev func() string) (net.PacketConn, error) {
	return newIngressConn(pc, dev, ifaceByIndex)
}

// IfaceLookup gives the name of an interface by its index and whether it is a loopback interface.
type IfaceLookup func(int) (string, bool, error)

// ingressConnLookup is ingressConn with the lookup of the interfaces (nil: the namespace of the thread that reads,
// ifaceByIndex). A socket of another network namespace needs a lookup in that namespace (the WireGuard bridge).
func ingressConnLookup(pc net.PacketConn, dev func() string, lookup IfaceLookup) (net.PacketConn, error) {
	if lookup == nil {
		lookup = ifaceByIndex
	}
	return newIngressConn(pc, dev, lookup)
}

func newIngressConn(pc net.PacketConn, dev func() string, lookup func(int) (string, bool, error)) (net.PacketConn,
	error) {
	u, ok := pc.(*net.UDPConn)
	if !ok {
		return nil, errors.New("zone: the stub socket is not UDP")
	}
	rc, err := u.SyscallConn()
	if err != nil {
		return nil, err
	}
	v6 := u.LocalAddr().(*net.UDPAddr).IP.To4() == nil
	var serr error
	if err := rc.Control(func(fd uintptr) {
		if v6 {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
		} else {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
		}
	}); err != nil {
		return nil, err
	}
	if serr != nil {
		return nil, serr
	}
	return &ingressFilter{PacketConn: boundConn{pc}, u: u, dev: dev, lookup: lookup}, nil
}

// ifaceByIndex gives the name of an interface and whether it is a loopback interface.
func ifaceByIndex(i int) (string, bool, error) {
	ifi, err := net.InterfaceByIndex(i)
	if err != nil {
		return "", false, err
	}
	return ifi.Name, ifi.Flags&net.FlagLoopback != 0, nil
}

// ingressFilter drops the packets of another interface. It keeps the verdict of each interface index for
// ingressCache (Nebula can make its interface again with a new index).
type ingressFilter struct {
	net.PacketConn
	u      *net.UDPConn
	dev    func() string
	lookup func(int) (string, bool, error)

	mu      sync.Mutex
	cached  string // the interface name of the verdicts
	since   time.Time
	verdict map[int]bool
}

const ingressCache = 30 * time.Second

func (c *ingressFilter) ReadFrom(b []byte) (int, net.Addr, error) {
	oob := make([]byte, 128)
	for {
		n, oobn, _, from, err := c.u.ReadMsgUDPAddrPort(b, oob)
		if err != nil {
			return n, nil, err
		}
		if c.accept(pktinfoIndex(oob[:oobn])) {
			return n, net.UDPAddrFromAddrPort(from), nil
		}
	}
}

func (c *ingressFilter) accept(index int) bool {
	if index <= 0 {
		return false
	}
	dev := c.dev()
	if dev == "" {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached != dev || time.Since(c.since) > ingressCache {
		c.cached, c.since, c.verdict = dev, time.Now(), map[int]bool{}
	}
	if v, ok := c.verdict[index]; ok {
		return v
	}
	name, loopback, err := c.lookup(index)
	v := err == nil && (loopback || name == dev)
	c.verdict[index] = v // the number of interfaces limits the map
	return v
}

// pktinfoIndex returns the interface index of IP_PKTINFO or IPV6_PKTINFO; 0 without one.
func pktinfoIndex(oob []byte) int {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return 0
	}
	for _, m := range msgs {
		switch {
		case m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_PKTINFO && len(m.Data) >= 4:
			return int(int32(binary.NativeEndian.Uint32(m.Data[0:4]))) // struct in_pktinfo: ipi_ifindex first
		case m.Header.Level == unix.IPPROTO_IPV6 && m.Header.Type == unix.IPV6_PKTINFO && len(m.Data) >= 20:
			return int(binary.NativeEndian.Uint32(m.Data[16:20])) // struct in6_pktinfo: the address, then the index
		}
	}
	return 0
}
