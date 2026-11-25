package policy

import (
	"net/netip"
	"slices"
	"sync"
)

// notPublic4 are the IPv4 ranges that an exit: rule does not give (ADR-0027, spike routing): this network, the
// private networks (RFC 1918), the shared address space (RFC 6598), loopback, link-local (also the metadata service
// of the cloud, 169.254.169.254), multicast and the reserved range.
var notPublic4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/3"),
}

// public6 is the global unicast range of IPv6: it does not contain ULA (fc00::/7), link-local and multicast.
var public6 = netip.MustParsePrefix("2000::/3")

var publicRanges = sync.OnceValue(func() []netip.Prefix {
	out := complement(netip.MustParsePrefix("0.0.0.0/0"), notPublic4)
	return append(out, public6)
})

// PublicRanges returns the public address ranges, sorted: the local_cidr rules of an exit node (plans/24), and the
// networks that the agent of an exit node forwards to.
func PublicRanges() []netip.Prefix { return slices.Clone(publicRanges()) }

// NotPublic returns the ranges that an exit node does not forward to (IPv4, and IPv6 outside 2000::/3).
func NotPublic() []netip.Prefix {
	return append(slices.Clone(notPublic4), netip.MustParsePrefix("::/3"), netip.MustParsePrefix("4000::/2"),
		netip.MustParsePrefix("8000::/1"))
}

// complement returns the smallest list of prefixes that covers p without the excluded prefixes, sorted.
func complement(p netip.Prefix, excluded []netip.Prefix) []netip.Prefix {
	for _, e := range excluded {
		if e.Bits() <= p.Bits() && e.Contains(p.Addr()) {
			return nil // p is excluded
		}
	}
	overlaps := false
	for _, e := range excluded {
		if p.Overlaps(e) {
			overlaps = true
			break
		}
	}
	if !overlaps {
		return []netip.Prefix{p}
	}
	bits := p.Bits() + 1
	lo := netip.PrefixFrom(p.Addr(), bits)
	hiAddr := p.Addr().AsSlice()
	hiAddr[(bits-1)/8] |= 1 << (7 - uint((bits-1)%8))
	hi := netip.PrefixFrom(netip.AddrFrom4([4]byte(hiAddr)), bits)
	return append(complement(lo, excluded), complement(hi, excluded)...)
}
