package runner

import (
	"errors"
	"net"
	"net/netip"

	"github.com/DefinedNet/netlink"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"github.com/scm2342/magrathea/internal/zone"
)

// startDNS starts the DNS of the bridge (plan 58 §5) on port 53 of the DNS addresses of the pools. The sockets are
// made on the thread of the namespace; the answers (and the queries of -dns forward to the resolvers of the host) run
// on the other threads. The UDP filter of S-291 takes only the packets of wg0: its index is read once in the
// namespace (the lookup of the host would read the interfaces of the host).
func startDNS(b *wgbridge.Bridge, t *nsThread) (*zone.Views, func(), error) {
	var wgIndex int
	if err := t.Do(func() error {
		l, err := netlink.LinkByName(wgbridge.WireGuardDev)
		if err == nil {
			wgIndex = l.Attrs().Index
		}
		return err
	}); err != nil {
		return nil, nil, err
	}
	lookup := func(i int) (string, bool, error) {
		if i == wgIndex {
			return wgbridge.WireGuardDev, false, nil
		}
		return "", false, nil
	}
	v := zone.NewViews()
	var stops []func()
	stop := func() {
		for _, s := range stops {
			s()
		}
	}
	for _, a := range []netip.Addr{b.DNS4, b.DNS6} {
		addr := netip.AddrPortFrom(a, 53).String()
		var pc net.PacketConn
		var l net.Listener
		if err := t.Do(func() (err error) {
			if pc, err = net.ListenPacket("udp", addr); err != nil {
				return err
			}
			if l, err = net.Listen("tcp", addr); err != nil {
				return errors.Join(err, pc.Close())
			}
			return nil
		}); err != nil {
			stop()
			return nil, nil, err
		}
		s, err := v.Serve(pc, l, wgbridge.WireGuardDev, lookup)
		if err != nil {
			_ = pc.Close()
			_ = l.Close()
			stop()
			return nil, nil, err
		}
		stops = append(stops, s)
	}
	return v, stop, nil
}
