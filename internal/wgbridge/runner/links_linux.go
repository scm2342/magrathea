package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/scm2342/magrathea/internal/wgbridge"
	"net"
	"net/netip"

	"github.com/DefinedNet/netlink"
	"github.com/scm2342/magrathea/internal/syscmd"
	"golang.org/x/sys/unix"
)

// wgMTU is the MTU of wg0: the MTU of the routes of the peers in the overlay (policy: 1280), so that a packet of a
// peer fits into the Nebula device of the identity without fragments.
const wgMTU = 1280

// hostLinkName is the name of wg0 in the namespace of the host, before the move: unique for each bridge (an
// interface name has at most 15 bytes).
func hostLinkName(id string) string {
	h := sha256.Sum256([]byte(id))
	return "mgwg" + hex.EncodeToString(h[:4]) + "w"
}

// setupLinks makes wg0 in the namespace of the host (its UDP socket stays there, on the port of the endpoint), moves
// it into the namespace of t, and sets lo, the addresses of the DNS of the bridge on wg0 (the routes of the pools)
// and the forwarding of the namespace.
func setupLinks(b *wgbridge.Bridge, t *nsThread) error {
	tmp := hostLinkName(b.ID)
	// This goroutine is not on t: the calls make their netlink sockets in the namespace of the host.
	if old, err := netlink.LinkByName(tmp); err == nil {
		// The rest of a start that stopped before the move.
		if err := netlink.LinkDel(old); err != nil {
			return fmt.Errorf("remove the old %s: %w", tmp, err)
		}
	}
	la := netlink.NewLinkAttrs()
	la.Name, la.MTU = tmp, wgMTU
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: la}); err != nil {
		return fmt.Errorf("make %s (is the module wireguard there?): %w", tmp, err)
	}
	link, err := netlink.LinkByName(tmp)
	if err != nil {
		return fmt.Errorf("find %s: %w", tmp, err)
	}
	if err := netlink.LinkSetNsFd(link, t.fd); err != nil {
		_ = netlink.LinkDel(link)
		return fmt.Errorf("move %s into the namespace: %w", tmp, err)
	}
	return t.Do(func() error {
		lo, err := netlink.LinkByName("lo")
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(lo); err != nil {
			return fmt.Errorf("lo: %w", err)
		}
		l, err := netlink.LinkByName(tmp)
		if err != nil {
			return fmt.Errorf("find %s in the namespace: %w", tmp, err)
		}
		if err := netlink.LinkSetName(l, wgbridge.WireGuardDev); err != nil {
			return fmt.Errorf("rename %s: %w", tmp, err)
		}
		for _, p := range []netip.Prefix{netip.PrefixFrom(b.DNS4, b.Pool4.Bits()), netip.PrefixFrom(b.DNS6,
			b.Pool6.Bits())} {
			a := &netlink.Addr{IPNet: &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}}
			if p.Addr().Is6() {
				a.Flags = unix.IFA_F_NODAD
			}
			if err := netlink.AddrAdd(l, a); err != nil {
				return fmt.Errorf("%s: address %s: %w", wgbridge.WireGuardDev, p, err)
			}
		}
		if err := netlink.LinkSetUp(l); err != nil {
			return fmt.Errorf("%s: %w", wgbridge.WireGuardDev, err)
		}
		// The forwarding between wg0 and the Nebula device, only in this namespace; the rules of Script limit it.
		if err := writeSysctl("/proc/sys/net/ipv4/ip_forward", "1"); err != nil {
			return err
		}
		return writeSysctl("/proc/sys/net/ipv6/conf/all/forwarding", "1")
	})
}

// applyRules loads the rules of Script into the namespace (nft, a child process of the thread of the namespace).
func applyRules(b *wgbridge.Bridge, ctx context.Context, t *nsThread) error {
	return t.Do(func() error {
		cmd, err := syscmd.Command(ctx, "nft", "-f", "-")
		if err != nil {
			return err
		}
		cmd.Stdin = bytes.NewReader([]byte(b.Script()))
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("nft: %w: %s", err, bytes.TrimSpace(out))
		}
		return nil
	})
}
