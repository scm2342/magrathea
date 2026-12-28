// Package gateway is the data plane of a subnet gateway (plans/24, ADR-0016): the file routing.json of a
// generation, and the keeper in `magrathea nebula` that sets IP forwarding, NAT (masquerade) and the block of new
// connections from the site into the overlay (ADR-0027) with nftables.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/scm2342/magrathea/internal/policy"
	"github.com/scm2342/magrathea/internal/syscmd"
)

// FileName is the name of the file in a generation.
const FileName = "routing.json"

// Table is the nftables table of Magrathea (family inet).
const Table = "magrathea"

// HostTable is the table of the rules that magrathea gateway rules writes for the host admin (S-246, SR-2026-12-10):
// the keeper owns Table in each mode (the mode off removes it), so the rules of the admin need another name.
const HostTable = "magrathea_host"

// The full tunnel through an exit node (plans/24, spike routing): Nebula marks its own packets (listen.so_mark);
// the rules send the other traffic to the route table, whose default route is the Nebula interface.
const (
	Mark         = 0x4d47 // "MG"
	RouteTable   = 4647
	prefExcluded = 5206 // the networks of routes.excluded: the main table
	prefBlock    = 5207 // the local network into the tunnel (block_local_network)
	prefMain     = 5208 // the main table without its default routes
	prefTunnel   = 5209 // all unmarked traffic into the route table
)

// File is the content of routing.json: the routes of this host as a gateway.
type File struct {
	Dev     string   `json:"dev"`               // the Nebula interface
	Overlay []string `json:"overlay,omitempty"` // the overlay networks (the sources of the NAT)
	// WireGuard are the WireGuard ranges of the network (plan 58 §3): also sources of the NAT of the routes (not of an
	// exit node: a WireGuard peer uses no exit node).
	WireGuard []string `json:"wireguard,omitempty"`
	Routes    []Route  `json:"routes,omitempty"`
	Exit      bool     `json:"exit,omitempty"` // an exit node: forward to the public address ranges, with NAT
	// FullTunnel: this device sends its traffic through an exit node (plans/24).
	FullTunnel *FullTunnel `json:"full_tunnel,omitempty"`
	// localNets are the networks of the routes of this host (the routing table at run time, F27 of the security
	// review): an exit node does not forward the overlay to them. The keeper sets them.
	localNets []string
	// forwardOther: the host admin permits the other forwarded traffic (Keeper.ForwardOther, S-243).
	forwardOther bool
	// mode is the firewall mode of the keeper (plan 54): protect has no NAT.
	mode string
	// table is the name of the table of the script (empty: Table); magrathea gateway rules writes HostTable (S-246).
	table string
}

// FullTunnel is the exit node that a device uses.
type FullTunnel struct {
	Exit              string `json:"exit"`
	IP4               string `json:"ip4,omitempty"` // the overlay addresses of the exit node
	IP6               string `json:"ip6,omitempty"`
	KillSwitch        bool   `json:"kill_switch,omitempty"`
	BlockLocalNetwork bool   `json:"block_local_network,omitempty"`
	// Excluded networks do not go through the exit node (the setting routes.excluded, plans/24).
	Excluded []string `json:"excluded,omitempty"`
}

// Route is one route of the gateway.
type Route struct {
	Name            string   `json:"name"`
	CIDRs           []string `json:"cidrs"`
	Routed          bool     `json:"routed,omitempty"`           // no NAT
	SiteConnections bool     `json:"site_connections,omitempty"` // new connections from the site pass
}

var (
	labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	devRE   = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
)

// Parse reads and checks routing.json. The values go into an nft script: the check is strict.
func Parse(b []byte) (*File, error) {
	f := &File{}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(f); err != nil {
		return nil, fmt.Errorf("routing.json: %w", err)
	}
	if f.Dev != "" && !devRE.MatchString(f.Dev) { // empty: the device of Nebula (macOS, plan 51)
		return nil, fmt.Errorf("routing.json: interface %q", f.Dev)
	}
	for _, s := range slices.Concat(f.Overlay, f.WireGuard) {
		if _, err := canonical(s); err != nil {
			return nil, err
		}
	}
	if ft := f.FullTunnel; ft != nil {
		if !labelRE.MatchString(ft.Exit) {
			return nil, fmt.Errorf("routing.json: exit node %q", ft.Exit)
		}
		a4, err4 := netip.ParseAddr(ft.IP4)
		a6, err6 := netip.ParseAddr(ft.IP6)
		if (ft.IP4 != "" && (err4 != nil || !a4.Is4())) || (ft.IP6 != "" && (err6 != nil || !a6.Is6())) || ft.IP4+ft.IP6 == "" {
			return nil, fmt.Errorf("routing.json: exit node addresses %q %q", ft.IP4, ft.IP6)
		}
		for _, s := range ft.Excluded {
			if _, err := canonical(s); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range f.Routes {
		if !labelRE.MatchString(r.Name) {
			return nil, fmt.Errorf("routing.json: route name %q", r.Name)
		}
		if len(r.CIDRs) == 0 {
			return nil, fmt.Errorf("routing.json: route %s without networks", r.Name)
		}
		for _, s := range r.CIDRs {
			if _, err := canonical(s); err != nil {
				return nil, err
			}
		}
	}
	return f, nil
}

func canonical(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil || p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("routing.json: network %q", s)
	}
	return p, nil
}

// Marshal returns routing.json.
func (f *File) Marshal() []byte {
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		panic(err) // only strings and bools
	}
	return append(b, '\n')
}

// families splits networks into IPv4 and IPv6.
func families(cidrs []string) (v4, v6 []string) {
	for _, s := range cidrs {
		if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
			v4 = append(v4, s)
		} else if err == nil {
			v6 = append(v6, s)
		}
	}
	return v4, v6
}

func set(cidrs []string) string { return "{ " + strings.Join(cidrs, ", ") + " }" }

// Script returns the nft script of the file, and which IP versions need forwarding. It replaces the table at once
// (one transaction). markers are the chains that say that Magrathea turned forwarding on (forwarding_v4,
// forwarding_v6): Magrathea turns it off again when the routes are gone.
func (f *File) Script(markers []string) (script string, v4, v6 bool) {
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
	all4, all6 := families(all)
	site4, site6 := families(site)
	nat4, nat6 := families(nat)
	ov4, ov6 := families(f.Overlay)
	dev := `"` + f.Dev + `"`
	var b strings.Builder
	name := Table
	if f.table != "" {
		name = f.table
	}
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\ntable inet %s {\n", name, name, name)
	if len(f.Routes) > 0 || f.Exit {
		b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n")
		// Replies always pass (plans/10); the traffic from the overlay goes only to the networks of the routes (the
		// Nebula firewall of the gateway already checked the policy), and new connections from the site are blocked.
		b.WriteString("\t\tct state established,related accept\n")
		if len(all4) > 0 {
			fmt.Fprintf(&b, "\t\tiifname %s ip daddr %s accept\n", dev, set(all4))
		}
		if len(all6) > 0 {
			fmt.Fprintf(&b, "\t\tiifname %s ip6 daddr %s accept\n", dev, set(all6))
		}
		if f.Exit {
			// An exit node (ADR-0027): not to its own private networks (a route above can permit them), else all.
			v4, v6 := families(prefixStrings(policy.NotPublic()))
			fmt.Fprintf(&b, "\t\tiifname %s ip daddr %s counter drop\n", dev, set(v4))
			fmt.Fprintf(&b, "\t\tiifname %s ip6 daddr %s counter drop\n", dev, set(v6))
			// The networks of the routes of the host (F27): also a global IPv6 network behind the exit node.
			l4, l6 := families(f.localNets)
			if len(l4) > 0 {
				fmt.Fprintf(&b, "\t\tiifname %s ip daddr %s counter drop\n", dev, set(l4))
			}
			if len(l6) > 0 {
				fmt.Fprintf(&b, "\t\tiifname %s ip6 daddr %s counter drop\n", dev, set(l6))
			}
			fmt.Fprintf(&b, "\t\tiifname %s accept\n", dev)
		}
		fmt.Fprintf(&b, "\t\tiifname %s counter drop\n", dev)
		if len(site4) > 0 {
			fmt.Fprintf(&b, "\t\toifname %s ip saddr %s accept\n", dev, set(site4))
		}
		if len(site6) > 0 {
			fmt.Fprintf(&b, "\t\toifname %s ip6 saddr %s accept\n", dev, set(site6))
		}
		fmt.Fprintf(&b, "\t\toifname %s counter drop\n", dev)
		// S-243: when Magrathea turned the forwarding on, the host does not route between its other interfaces (the
		// forwarding of Linux is for all of them). Not when it was on before (the host admin decided), and not with
		// ForwardOther (for example Docker, libvirt or LXD that start later on the same host).
		if !f.forwardOther && f.mode != ModeProtect {
			for _, m := range []struct{ marker, family string }{{"forwarding_v4", "ipv4"}, {"forwarding_v6", "ipv6"}} {
				if slices.Contains(markers, m.marker) {
					fmt.Fprintf(&b, "\t\tmeta nfproto %s counter drop comment \"other forwarding\"\n", m.family)
				}
			}
		}
		b.WriteString("\t}\n")
		// The input chain (F27): from the overlay, only the overlay addresses of this host (the Nebula firewall checks
		// the policy) and the networks of its routes; not its other addresses (the services on its public address).
		b.WriteString("\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n")
		if len(all4) > 0 {
			fmt.Fprintf(&b, "\t\tiifname %s ip daddr %s accept\n", dev, set(all4))
		}
		if len(all6) > 0 {
			fmt.Fprintf(&b, "\t\tiifname %s ip6 daddr %s accept\n", dev, set(all6))
		}
		if len(ov4) > 0 {
			fmt.Fprintf(&b, "\t\tiifname %s ip daddr != %s fib daddr type local counter drop\n", dev, set(ov4))
		}
		if len(ov6) > 0 {
			fmt.Fprintf(&b, "\t\tiifname %s ip6 daddr != %s fib daddr type local counter drop\n", dev, set(ov6))
		}
		b.WriteString("\t}\n")
	}
	if (len(f.Routes) > 0 || f.Exit) && f.mode != ModeProtect {
		// NAT: the hosts of the site see the address of the gateway (in postrouting, the input interface is not known:
		// the source is an overlay address). Not in the mode protect: the host admin sets it (plan 54 §3).
		b.WriteString("\tchain postrouting {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
		if f.Exit {
			// All traffic from the overlay to other interfaces (the sets of the routes would overlap 0.0.0.0/0).
			nat4, nat6 = nil, nil
			if len(ov4) > 0 {
				fmt.Fprintf(&b, "\t\tip saddr %s oifname != %s masquerade\n", set(ov4), dev)
			}
			if len(ov6) > 0 {
				fmt.Fprintf(&b, "\t\tip6 saddr %s oifname != %s masquerade\n", set(ov6), dev)
			}
		}
		wg4, wg6 := families(f.WireGuard)
		src4, src6 := slices.Concat(ov4, wg4), slices.Concat(ov6, wg6)
		if len(nat4) > 0 && len(src4) > 0 {
			fmt.Fprintf(&b, "\t\tip saddr %s ip daddr %s oifname != %s masquerade\n", set(src4), set(nat4), dev)
		}
		if len(nat6) > 0 && len(src6) > 0 {
			fmt.Fprintf(&b, "\t\tip6 saddr %s ip6 daddr %s oifname != %s masquerade\n", set(src6), set(nat6), dev)
		}
		b.WriteString("\t}\n")
	}
	if f.killSwitch() {
		// The kill switch (plans/10): no traffic of this device leaves outside the tunnel, except the packets of
		// Nebula (marked), DHCP, the neighbor discovery and, unless it is blocked, the local network.
		b.WriteString("\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n")
		fmt.Fprintf(&b, "\t\toifname \"lo\" accept\n\t\tmeta mark 0x%x accept\n\t\toifname %s accept\n", Mark, dev)
		// S-290: only the DHCP clients: their source ports (68, 546) need a privilege, so a process of a user can not
		// send to these ports of each destination.
		b.WriteString("\t\tudp sport 68 udp dport 67 accept\n\t\tudp sport 546 udp dport 547 accept\n")
		b.WriteString("\t\ticmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
		if !f.FullTunnel.BlockLocalNetwork {
			v4, _ := families(prefixStrings(policy.NotPublic()))
			fmt.Fprintf(&b, "\t\tip daddr %s accept\n", set(v4))
			b.WriteString("\t\tip6 daddr { fc00::/7, fe80::/10, ff00::/8 } accept\n")
		}
		b.WriteString("\t\tcounter drop\n\t}\n")
	}
	for _, m := range markers {
		fmt.Fprintf(&b, "\tchain %s {\n\t}\n", m)
	}
	b.WriteString("}\n")
	return b.String(), len(all4) > 0 || f.Exit, len(all6) > 0 || f.Exit
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

// Sysctls of the forwarding.
const (
	Forward4 = "/proc/sys/net/ipv4/ip_forward"
	Forward6 = "/proc/sys/net/ipv6/conf/all/forwarding"
)

// System is the access of the keeper to the host: nft and the sysctls. Tests replace it.
type System interface {
	Nft(ctx context.Context, stdin string, args ...string) (string, error)
	ReadSysctl(path string) (string, error)
	WriteSysctl(path, value string) error
	IP(ctx context.Context, args ...string) (string, error)
}

// Host is the System of the real host: the nft program (internal/syscmd: not from PATH) and /proc/sys.
// CAP_NET_ADMIN is sufficient for both (the unit of `magrathea nebula` has it).
type Host struct{}

func (Host) Nft(ctx context.Context, stdin string, args ...string) (string, error) {
	cmd, err := syscmd.Command(ctx, "nft", args...)
	if err != nil {
		return "", err
	}
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func (Host) ReadSysctl(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func (Host) WriteSysctl(path, value string) error {
	return os.WriteFile(path, []byte(value+"\n"), 0o644)
}

// Keeper keeps the nftables table and the forwarding equal to routing.json. Another program can remove the table
// (for example a firewall that flushes the full ruleset): each step checks that the table is there.
type Keeper struct {
	Path     string // routing.json
	Sys      System
	Log      *slog.Logger
	Interval time.Duration // default 10 s
	// ForwardOther: the host forwards also the traffic that is not of the overlay when Magrathea turned the forwarding
	// on (the flag -forward-other of magrathea nebula; S-243). Default: the chain forward drops it.
	ForwardOther bool
	// Mode is the firewall mode (ModeManaged, ModeProtect, ModeOff; empty: managed), the flag -firewall of magrathea
	// nebula (plan 54 §3).
	Mode string
	// StatusPath is the status file for the agent (StatusFile in the runtime directory); empty: none.
	StatusPath string
	// MarkerPath keeps the markers of the forwarding that Magrathea turned on (MarkerFile in the runtime directory,
	// S-256): they survive a flush of the ruleset while magrathea nebula does not run. Empty: only in the table.
	MarkerPath string
	// Forwarding reads the forwarding of IPv4 and IPv6 of a host where the keeper changes nothing (OpenBSD and
	// FreeBSD: no device name in routing.json, plan 57 step e): the keeper writes only the status, the mode off and
	// the warning of the forwarding. Nil (macOS): no status.
	Forwarding   func() (v4, v6 bool, err error)
	now          func() time.Time // tests
	lastDrops    string           // the drops of other tables in the last log
	otherPackets int64            // the last counter of the drop of S-243
	lastDiagErr  string           // the last error of the diagnosis (logged once, S-259)
	otherAt      time.Time        // the last time that the counter increased
	last         string           // the last script that was applied
	owned        []string         // the markers of the last script: also when another program removed the table
	Tunnels      Tunnels          // nil: the keeper assumes a tunnel to the exit node
	exitOn       string           // the exit node of the installed full tunnel
	exitKey      string           // its settings (the exit node, its addresses, block_local_network)
	cleaned      bool             // the rules of a full tunnel were removed (once after the start)
	downSince    time.Time        // since then, no tunnel to the exit node
	fallBack     atomic.Bool      // the full tunnel fell back (no kill switch, no tunnel for fallbackAfter)
}

// FallBack reports whether the full tunnel fell back: the exit node has no tunnel for fallbackAfter, there is no
// kill switch, and the traffic goes directly. The DNS of the exit node falls back too (resolved.Keeper).
func (k *Keeper) FallBack() bool { return k.fallBack.Load() }

// markers returns the marker chains of the table (empty: no table).
func (k *Keeper) markers(ctx context.Context) (exists bool, markers []string) {
	out, err := k.Sys.Nft(ctx, "", "list", "table", "inet", Table)
	if err != nil {
		return false, nil
	}
	for _, m := range []string{"forwarding_v4", "forwarding_v6"} {
		if strings.Contains(out, "chain "+m+" ") {
			markers = append(markers, m)
		}
	}
	return true, markers
}

// Step does one comparison and, if necessary, one change.
func (k *Keeper) Step(ctx context.Context) error {
	b, err := os.ReadFile(k.Path)
	if errors.Is(err, os.ErrNotExist) {
		// No routing.json (a server node, an older agent, or the network was forgotten): Magrathea does not touch the
		// host, but gives back what this keeper set (S-264: else the kill switch stays after "Forget network").
		if k.last == "" && k.exitOn == "" && len(k.owned) == 0 && len(k.loadMarkers()) == 0 {
			k.removeStatus()
			return nil
		}
		if err := Release(ctx, k.Sys, k.MarkerPath, k.StatusPath); err != nil {
			return err
		}
		k.Log.Info("gateway: no routing file (the network was removed): the table, the rules of the full tunnel and " +
			"the forwarding of Magrathea removed")
		k.last, k.owned, k.exitOn, k.exitKey, k.cleaned = "", nil, "", "", true
		k.fallBack.Store(false)
		return nil
	}
	if err != nil {
		return err
	}
	f, err := Parse(b)
	if err != nil {
		return err
	}
	if f.Dev == "" {
		// No device name (macOS, plan 51; OpenBSD and FreeBSD, plan 57): no nftables, no routing table of Linux.
		return k.statusWithoutDevice(f)
	}
	// The kill switch first (it blocks), then the routes of the full tunnel.
	if err := k.table(ctx, f); err != nil {
		return err
	}
	terr := k.tunnel(ctx, f)
	if err := k.status(ctx, f); err != nil { // after the tunnel: the status has its fallback
		k.Log.Warn("gateway: the status file not written", "error", err)
	}
	return terr
}

// killSwitch reports whether the file needs the output chain of the kill switch.
func (f *File) killSwitch() bool { return f.FullTunnel != nil && f.FullTunnel.KillSwitch }

// table keeps the nftables table and the forwarding.
func (k *Keeper) table(ctx context.Context, f *File) error {
	f.forwardOther, f.mode = k.ForwardOther, k.mode()
	exists, markers := k.markers(ctx)
	for _, m := range append(slices.Clone(k.owned), k.loadMarkers()...) {
		if !slices.Contains(markers, m) {
			markers = append(markers, m)
		}
	}
	if f.mode == ModeOff || len(f.Routes) == 0 && !f.Exit && !f.killSwitch() {
		if !exists && len(markers) == 0 {
			k.last = ""
			return nil
		}
		if exists {
			if _, err := k.Sys.Nft(ctx, "", "delete", "table", "inet", Table); err != nil {
				return err
			}
		}
		for _, m := range markers {
			if err := k.Sys.WriteSysctl(map[string]string{"forwarding_v4": Forward4, "forwarding_v6": Forward6}[m], "0"); err != nil {
				return err
			}
		}
		if f.mode == ModeOff {
			k.Log.Warn("gateway: the firewall mode off: no table of Magrathea; the host admin sets the forwarding, the NAT "+
				"and the protections (the site block, the input limit, the kill switch)", "forwarding_off", strings.Join(markers, " "))
		} else {
			k.Log.Info("gateway: no routes and no kill switch; nftables table removed", "forwarding_off", strings.Join(markers, " "))
		}
		k.last, k.owned = "", nil
		k.saveMarkers()
		return nil
	}
	if f.Exit {
		nets, err := localNetworks(ctx, k.Sys, f.Dev)
		if err != nil {
			return fmt.Errorf("gateway: the routes of the host: %w", err)
		}
		f.localNets = nets
	}
	_, v4, v6 := f.Script(nil)
	// A version without routes now: forwarding off again, if Magrathea turned it on.
	for _, w := range []struct {
		on     bool
		path   string
		marker string
	}{{v4, Forward4, "forwarding_v4"}, {v6, Forward6, "forwarding_v6"}} {
		// The mode protect: the host admin keeps the forwarding; Magrathea gives back what it turned on.
		if i := slices.Index(markers, w.marker); i >= 0 && (!w.on || f.mode != ModeManaged) {
			if err := k.Sys.WriteSysctl(w.path, "0"); err != nil {
				return err
			}
			markers = slices.Delete(markers, i, i+1)
		}
	}
	for _, w := range []struct {
		on     bool
		path   string
		marker string
	}{{v4, Forward4, "forwarding_v4"}, {v6, Forward6, "forwarding_v6"}} {
		if !w.on || f.mode != ModeManaged || slices.Contains(markers, w.marker) {
			continue
		}
		if v, err := k.Sys.ReadSysctl(w.path); err == nil && v == "0" {
			markers = append(markers, w.marker) // Magrathea turns it on, and later off
		}
	}
	slices.Sort(markers)
	script, _, _ := f.Script(markers)
	if exists && script == k.last {
		return nil
	}
	if _, err := k.Sys.Nft(ctx, script, "-f", "-"); err != nil {
		return err
	}
	for _, w := range []struct {
		on   bool
		path string
	}{{v4, Forward4}, {v6, Forward6}} {
		if w.on && f.mode == ModeManaged {
			if err := k.Sys.WriteSysctl(w.path, "1"); err != nil {
				return err
			}
		}
	}
	if k.last != "" && !exists {
		k.Log.Warn("gateway: the nftables table was gone (another program removed it); set again")
	} else {
		var names []string
		for _, r := range f.Routes {
			names = append(names, r.Name)
		}
		k.Log.Info("gateway: forwarding, NAT and the site block set", "routes", strings.Join(names, " "), "exit_node", f.Exit,
			"kill_switch", f.killSwitch())
	}
	k.last, k.owned = script, markers
	k.saveMarkers()
	return nil
}

// loadMarkers returns the markers of MarkerPath (S-256): only the known names.
func (k *Keeper) loadMarkers() []string {
	if k.MarkerPath == "" {
		return nil
	}
	b, err := os.ReadFile(k.MarkerPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			k.Log.Warn("gateway: the markers of the forwarding not read", "error", err)
		}
		return nil
	}
	var out []string
	for _, m := range strings.Fields(string(b)) {
		if (m == "forwarding_v4" || m == "forwarding_v6") && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

// saveMarkers writes k.owned to MarkerPath, or removes the file when there are none (S-256).
func (k *Keeper) saveMarkers() {
	if k.MarkerPath == "" {
		return
	}
	var err error
	if len(k.owned) == 0 {
		if err = os.Remove(k.MarkerPath); errors.Is(err, os.ErrNotExist) {
			err = nil
		}
	} else {
		err = writeAtomic(k.MarkerPath, []byte(strings.Join(k.owned, " ")+"\n"), 0o600)
	}
	if err != nil {
		k.Log.Warn("gateway: the markers of the forwarding not written", "error", err)
	}
}

// removeStatus removes the status file (no routing file: no status of the routes).
func (k *Keeper) removeStatus() {
	if k.StatusPath != "" {
		_ = os.Remove(k.StatusPath)
	}
}

// Release removes the state of the host that a keeper set (S-264): the table of Magrathea (the kill switch, the
// forwarding rules and the NAT), the rules and the routes of the full tunnel, the forwarding that Magrathea turned on
// (the markers of the table and of markerPath), and the files markerPath and statusPath (empty: none). The keeper
// calls it when the routing file goes; `magrathea gateway release` calls it at the uninstall.
func Release(ctx context.Context, sys System, markerPath, statusPath string) error {
	// S-289: a marker file that can not be read is an error (the forwarding can stay on); the keeper gets a logger.
	if markerPath != "" {
		if _, err := os.ReadFile(markerPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("gateway: the markers of the forwarding: %w", err)
		}
	}
	k := &Keeper{Sys: sys, MarkerPath: markerPath, Log: slog.New(slog.DiscardHandler)}
	exists, markers := k.markers(ctx)
	for _, m := range k.loadMarkers() {
		if !slices.Contains(markers, m) {
			markers = append(markers, m)
		}
	}
	if exists {
		if _, err := sys.Nft(ctx, "", "delete", "table", "inet", Table); err != nil {
			return err
		}
	}
	for _, m := range markers {
		if err := sys.WriteSysctl(map[string]string{"forwarding_v4": Forward4, "forwarding_v6": Forward6}[m], "0"); err != nil {
			return err
		}
	}
	if err := k.tunnelOff(ctx); err != nil {
		return err
	}
	for _, f := range []string{markerPath, statusPath} {
		if f == "" {
			continue
		}
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Run calls Step until ctx ends. It logs each new error once.
func (k *Keeper) Run(ctx context.Context) {
	if k.Sys == nil {
		k.Sys = Host{}
	}
	if k.Interval == 0 {
		k.Interval = 10 * time.Second
	}
	var lastErr string
	for {
		msg := ""
		if err := k.Step(ctx); err != nil {
			msg = err.Error()
		}
		if msg != "" && msg != lastErr {
			k.Log.Warn("gateway: routing not set (nft must be installed; the unit needs CAP_NET_ADMIN)", "error", msg)
		}
		lastErr = msg
		select {
		case <-ctx.Done():
			return
		case <-time.After(k.Interval):
		}
	}
}

// localNetworks returns the networks of the routes of the host (the main table): not the default routes, not the
// routes of the Nebula interface dev, only unicast routes; a host route is a /32 or /128. Sorted.
func localNetworks(ctx context.Context, sys System, dev string) ([]string, error) {
	var out []string
	for _, fam := range []string{"-4", "-6"} {
		raw, err := sys.IP(ctx, fam, "-j", "route", "show", "table", "main")
		if err != nil {
			return nil, err
		}
		var routes []struct {
			Dst  string `json:"dst"`
			Dev  string `json:"dev"`
			Type string `json:"type"`
		}
		if err := json.Unmarshal([]byte(raw), &routes); err != nil {
			return nil, fmt.Errorf("ip %s route: %w", fam, err)
		}
		for _, r := range routes {
			if r.Dst == "default" || r.Dev == dev || (r.Type != "" && r.Type != "unicast") {
				continue
			}
			p, err := netip.ParsePrefix(r.Dst)
			if err != nil {
				a, aerr := netip.ParseAddr(r.Dst)
				if aerr != nil {
					continue
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			out = append(out, p.Masked().String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}
