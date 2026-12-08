package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/syscmd"
)

// Tunnels is the view of the keeper on Nebula: is there a tunnel to the exit node, and start one. `magrathea
// nebula` gives its Nebula control; nil: the keeper assumes a tunnel.
type Tunnels interface {
	Up(addr netip.Addr) bool
	Connect(addr netip.Addr)
}

// fallbackAfter: without the kill switch, the full tunnel goes away when the exit node has no tunnel this long;
// it comes back with the tunnel.
const fallbackAfter = 30 * time.Second

// private are the destinations that go into the tunnel with block_local_network (the exit node then refuses
// them). Link-local stays local: the neighbor discovery and DHCP need it.
var private4 = []string{"10.0.0.0/8", "100.64.0.0/10", "172.16.0.0/12", "192.168.0.0/16"}
var private6 = []string{"fc00::/7"}

// LocalNetworks are the private networks of the full tunnel (IPv4, then IPv6): they stay local unless
// block_local_network (Android: excluded routes of the VpnService, plan 28).
func LocalNetworks() []string { return append(append([]string{}, private4...), private6...) }

// IP runs the ip program (iproute2; internal/syscmd: not from PATH).
func (Host) IP(ctx context.Context, args ...string) (string, error) {
	cmd, err := syscmd.Command(ctx, "ip", args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// rule is one ip rule of the full tunnel.
type rule struct {
	pref int
	args []string
}

// rules returns the ip rules of one IP version (fam -4 or -6), in the order of installation: the mark rule comes
// last, so that the traffic goes to the route table only when the other rules are there (spike routing, E0).
func rules(fam string, block bool, excluded []string) []rule {
	var out []rule
	for _, p := range excluded { // the setting routes.excluded (plans/24): not through the exit node
		if pp, err := netip.ParsePrefix(p); err == nil && pp.Addr().Is4() == (fam == "-4") {
			out = append(out, rule{prefExcluded, []string{"to", p, "table", "main"}})
		}
	}
	if block {
		list := private4
		if fam == "-6" {
			list = private6
		}
		for _, p := range list {
			out = append(out, rule{prefBlock, []string{"to", p, "not", "fwmark", fmt.Sprintf("0x%x", Mark), "table", strconv.Itoa(RouteTable)}})
		}
	}
	out = append(out,
		rule{prefMain, []string{"table", "main", "suppress_prefixlength", "0"}},
		rule{prefTunnel, []string{"not", "fwmark", fmt.Sprintf("0x%x", Mark), "table", strconv.Itoa(RouteTable)}})
	return out
}

// installed returns the rules of the version with a preference of Magrathea.
func (k *Keeper) installed(ctx context.Context, fam string) (string, error) {
	return k.Sys.IP(ctx, fam, "rule", "show")
}

func hasPref(list string, pref int, to string) bool {
	for _, l := range strings.Split(list, "\n") {
		if strings.HasPrefix(l, strconv.Itoa(pref)+":") && (to == "" || strings.Contains(l, "to "+to+" ")) {
			return true
		}
	}
	return false
}

// tunnelOff removes the rules first (the mark rule first), then the routes of the table.
func (k *Keeper) tunnelOff(ctx context.Context) error {
	for _, fam := range []string{"-4", "-6"} {
		list, err := k.installed(ctx, fam)
		if err != nil {
			return err
		}
		for _, pref := range []int{prefTunnel, prefMain, prefBlock, prefExcluded} {
			for i := 0; i < 16 && hasPref(list, pref, ""); i++ {
				if _, err := k.Sys.IP(ctx, fam, "rule", "del", "pref", strconv.Itoa(pref)); err != nil {
					return err
				}
				if list, err = k.installed(ctx, fam); err != nil {
					return err
				}
			}
		}
		if _, err := k.Sys.IP(ctx, fam, "route", "flush", "table", strconv.Itoa(RouteTable)); err != nil &&
			!strings.Contains(err.Error(), "FIB table does not exist") {
			return err
		}
	}
	return nil
}

// tunnelOn installs the routes of the table, then the rules (idempotent).
func (k *Keeper) tunnelOn(ctx context.Context, f *File) error {
	ft := f.FullTunnel
	for _, v := range []struct{ fam, ip string }{{"-4", ft.IP4}, {"-6", ft.IP6}} {
		if v.ip == "" {
			continue
		}
		if _, err := k.Sys.IP(ctx, v.fam, "route", "replace", "default", "dev", f.Dev, "table", strconv.Itoa(RouteTable)); err != nil {
			return err
		}
		list, err := k.installed(ctx, v.fam)
		if err != nil {
			return err
		}
		for _, r := range rules(v.fam, ft.BlockLocalNetwork, ft.Excluded) {
			to := ""
			if r.args[0] == "to" {
				to = r.args[1]
			}
			if hasPref(list, r.pref, to) {
				continue
			}
			if _, err := k.Sys.IP(ctx, append([]string{v.fam, "rule", "add", "pref", strconv.Itoa(r.pref)}, r.args...)...); err != nil {
				return err
			}
		}
	}
	return nil
}

// tunnel keeps the full tunnel through the exit node (plans/24). With the kill switch, the rules stay also when
// the exit node is not reachable (the traffic stops); without it, they go away after fallbackAfter without a
// tunnel (the traffic goes directly), and come back with the tunnel.
func (k *Keeper) tunnel(ctx context.Context, f *File) error {
	ft := f.FullTunnel
	if ft == nil {
		k.fallBack.Store(false)
		if k.exitOn != "" || !k.cleaned {
			if err := k.tunnelOff(ctx); err != nil {
				return err
			}
			if k.exitOn != "" {
				k.Log.Info("exit node: full tunnel removed", "exit", k.exitOn)
			}
			k.exitOn, k.cleaned = "", true
		}
		return nil
	}
	k.cleaned = false
	addr, _ := netip.ParseAddr(ft.IP4)
	if !addr.IsValid() {
		addr, _ = netip.ParseAddr(ft.IP6)
	}
	up := k.Tunnels == nil || k.Tunnels.Up(addr)
	if !up && k.Tunnels != nil {
		k.Tunnels.Connect(addr)
	}
	now := time.Now()
	if up {
		k.downSince = time.Time{}
	} else if k.downSince.IsZero() {
		k.downSince = now
	}
	want := ft.KillSwitch || up || (k.exitOn == ft.Exit && now.Sub(k.downSince) < fallbackAfter)
	k.fallBack.Store(!want)
	if !want {
		if k.exitOn != "" {
			if err := k.tunnelOff(ctx); err != nil {
				return err
			}
			k.Log.Warn("exit node not reachable: the traffic and the DNS go directly until it is reachable again (no "+
				"kill switch)",
				"exit", ft.Exit)
			k.exitOn = ""
		}
		return nil
	}
	key := fmt.Sprintf("%s %s %s %v %v", ft.Exit, ft.IP4, ft.IP6, ft.BlockLocalNetwork, ft.Excluded)
	if k.exitOn != "" && k.exitKey != key {
		if err := k.tunnelOff(ctx); err != nil { // other settings: the rules can differ
			return err
		}
		k.exitOn = ""
	}
	if err := k.tunnelOn(ctx, f); err != nil {
		return err
	}
	if k.exitOn != ft.Exit {
		k.Log.Info("exit node: full tunnel set", "exit", ft.Exit, "kill_switch", ft.KillSwitch,
			"block_local_network", ft.BlockLocalNetwork)
	}
	k.exitOn, k.exitKey = ft.Exit, key
	return nil
}
