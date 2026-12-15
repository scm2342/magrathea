package gateway

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/scm2342/magrathea/internal/policy"
)

// PFGroup is the interface group of the Nebula device on OpenBSD and FreeBSD: magrathea nebula puts its device into
// it (the device is the next free tunN), and the pf rules use the group (plan 57 step e).
const PFGroup = "magrathea"

// pfIfRE is an interface name or an interface group of pf (for example vio0, em1 or egress).
var pfIfRE = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.]{0,14}$`)

// PF returns the pf rules of Magrathea for the file in the mode managed or protect (off: all rules, as Rules), for the
// ruleset of the host admin of OpenBSD and FreeBSD (an anchor or pf.conf; question 442: Magrathea does not change pf).
// natIf is the interface of the NAT (the site and, for an exit node, the internet); local are the networks of the
// interfaces of the host (HostNetworks), which an exit node blocks (F27, S-361). The rules are the rules of the
// nftables script: from the overlay only to the routes and to the overlay (the Nebula firewall checks the policy);
// new connections from the site only with site_connections; the NAT of the overlay for the routes without -routed.
// pf has no hook for the forwarded traffic: the rules on the interface group match also the traffic of this host,
// and "self" (the addresses of this host when pf loads the rules) separates it.
func (f *File) PF(mode, natIf string, local []string) (string, error) {
	mode, err := ParseMode(mode)
	if err != nil {
		return "", err
	}
	if !pfIfRE.MatchString(natIf) {
		return "", fmt.Errorf("gateway: the interface %q is not an interface name or group", natIf)
	}
	if f.killSwitch() {
		return "", errors.New("gateway: a kill switch needs Linux (no exit node in use on this system)")
	}
	var all, site, nat []string
	for _, r := range f.Routes {
		all = append(all, r.CIDRs...)
		if r.SiteConnections {
			site = append(site, r.CIDRs...)
		}
		if !r.Routed {
			nat = append(nat, r.CIDRs...)
		}
	}
	list := func(cidrs []string) string { return "{ " + strings.Join(cidrs, ", ") + " }" }
	var b strings.Builder
	b.WriteString("# The pf rules of Magrathea (magrathea gateway rules -format pf): for an anchor or pf.conf. pf expands\n" +
		"# self and the interfaces at the load: load the rules again after a change of the addresses or of the routes.\n")
	fmt.Fprintf(&b, "magrathea_if = %q\nmagrathea_nat_if = %q\n", PFGroup, natIf)
	if len(f.Overlay) > 0 {
		fmt.Fprintf(&b, "table <magrathea_overlay> const %s\n", list(f.Overlay))
	}
	if len(all) > 0 {
		fmt.Fprintf(&b, "table <magrathea_routes> const %s\n", list(all))
	}
	if len(site) > 0 {
		fmt.Fprintf(&b, "table <magrathea_site> const %s\n", list(site))
	}
	if f.Exit {
		fmt.Fprintf(&b, "table <magrathea_private> const %s\n", list(prefixStrings(policy.NotPublic())))
		if len(local) > 0 {
			fmt.Fprintf(&b, "table <magrathea_local> const %s\n", list(local))
		}
	}
	// The NAT: the hosts of the site (and the internet of an exit node) see the address of this host. Not in the
	// mode protect: the host admin sets it (plan 54 §3).
	if mode != ModeProtect && len(f.Overlay) > 0 {
		for _, fam := range []string{"inet", "inet6"} {
			ov4, ov6 := families(f.Overlay)
			n4, n6 := families(nat)
			ov, n := ov4, n4
			if fam == "inet6" {
				ov, n = ov6, n6
			}
			if len(ov) == 0 {
				continue
			}
			switch {
			case f.Exit:
				fmt.Fprintf(&b, "match out on $magrathea_nat_if %s from <magrathea_overlay> nat-to ($magrathea_nat_if)\n", fam)
			case len(n) > 0:
				fmt.Fprintf(&b, "match out on $magrathea_nat_if %s from <magrathea_overlay> to %s nat-to ($magrathea_nat_if)\n",
					fam, list(n))
			}
		}
	}
	// From the overlay: the networks of the routes and the overlay addresses of this host.
	if len(all) > 0 {
		b.WriteString("pass in quick on $magrathea_if to <magrathea_routes>\n")
	}
	if len(f.Overlay) > 0 {
		b.WriteString("pass in quick on $magrathea_if to <magrathea_overlay>\n")
	}
	if f.Exit {
		// An exit node (ADR-0027): not to the other addresses of this host, not to the private networks and the
		// networks of its interfaces (F27, S-361: also a public network of another interface; a route above can
		// permit them), else all.
		b.WriteString("block in quick on $magrathea_if to self\n")
		b.WriteString("block in quick on $magrathea_if to <magrathea_private>\n")
		b.WriteString("block in quick on $magrathea_if to ($magrathea_nat_if:network)\n")
		if len(local) > 0 {
			b.WriteString("block in quick on $magrathea_if to <magrathea_local>\n")
		}
		b.WriteString("pass in quick on $magrathea_if\n")
	} else {
		b.WriteString("block in quick on $magrathea_if\n")
	}
	// Into the overlay: the traffic of this host, the new connections from the site with site_connections; the
	// replies pass through the states of the rules above.
	b.WriteString("pass out quick on $magrathea_if from self\n")
	if len(site) > 0 {
		b.WriteString("pass out quick on $magrathea_if from <magrathea_site>\n")
	}
	b.WriteString("block out quick on $magrathea_if\n")
	return b.String(), nil
}

// HostNetworks returns the networks of the addresses of the interfaces of the host (net.Interface.Addrs) for the pf
// rules of an exit node (S-361): canonical and sorted, without the overlay (the Nebula device), the loopback and the
// link-local networks (in <magrathea_private>).
func HostNetworks(addrs []netip.Prefix, overlay []string) []string {
	var ov []netip.Prefix
	for _, o := range overlay {
		if p, err := netip.ParsePrefix(o); err == nil {
			ov = append(ov, p.Masked())
		}
	}
	var out []string
	for _, a := range addrs {
		ip := a.Addr().Unmap()
		if !a.IsValid() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		p := netip.PrefixFrom(ip, a.Bits()).Masked()
		if slices.ContainsFunc(ov, func(o netip.Prefix) bool { return o.Overlaps(p) }) {
			continue
		}
		out = append(out, p.String())
	}
	slices.SortFunc(out, func(a, b string) int {
		pa, pb := netip.MustParsePrefix(a), netip.MustParsePrefix(b)
		if c := pa.Addr().Compare(pb.Addr()); c != 0 {
			return c
		}
		return pa.Bits() - pb.Bits()
	})
	return slices.Compact(out)
}
