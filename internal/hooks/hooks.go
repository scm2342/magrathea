// Package hooks is the service magrathea hooks (release 0.41, plan 54 §6, questions 441 and 442): it watches the
// agent and runs the local files of the hook directory at each event, as root. Only the host admin puts hooks
// there; the network can not start, name, change or send a hook.
package hooks

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/gateway"
)

// Version is the version of the event (the JSON on stdin and MAGRATHEA_HOOK_VERSION). New fields can come in a
// version; the meaning of a field does not change.
const Version = 1

// The events (argv[1] of a hook). A hook ignores the events that it does not know.
const (
	EventStart        = "start"             // the service started: the current state
	EventConnected    = "connected"         // Nebula runs, and the device is connected
	EventDisconnected = "disconnected"      // the user disconnected the device, or Nebula stopped
	EventAddresses    = "addresses-changed" // the overlay addresses of the certificate in use changed
	EventRoutes       = "routes-changed"    // the routes of this host as a gateway, or its role as an exit node, changed
	EventExit         = "exit-changed"      // the exit node in use changed
)

// Event is the JSON on stdin of a hook.
type Event struct {
	Version   int       `json:"version"`
	Event     string    `json:"event"`
	Time      time.Time `json:"time"`
	Device    string    `json:"device,omitempty"`
	Network   string    `json:"network,omitempty"`
	Connected bool      `json:"connected"`
	Interface string    `json:"interface,omitempty"` // the Nebula interface, for example mg0
	Addresses []string  `json:"addresses,omitempty"` // the overlay addresses of this device
	Exit      *Exit     `json:"exit,omitempty"`      // the exit node that this device uses
	Gateway   *Gateway  `json:"gateway,omitempty"`   // this host as a gateway or an exit node
}

// Exit is the exit node that the device uses.
type Exit struct {
	Name              string `json:"name"`
	KillSwitch        bool   `json:"kill_switch"`
	BlockLocalNetwork bool   `json:"block_local_network"`
	// FirewallMode is the firewall mode of this host when it is not managed (S-248): with off, Magrathea does not
	// enforce the kill switch.
	FirewallMode string `json:"firewall_mode,omitempty"`
}

// Gateway is this host as a gateway or an exit node: the data of the rules of a host admin (question 442).
type Gateway struct {
	Overlay  []string `json:"overlay,omitempty"` // the overlay networks (the sources of the NAT)
	Routes   []Route  `json:"routes,omitempty"`
	ExitNode bool     `json:"exit_node"` // the host forwards the overlay to the public addresses, with NAT
}

// Route is a route of this host as a gateway.
type Route struct {
	Name            string   `json:"name"`
	Networks        []string `json:"networks"`
	NAT             bool     `json:"nat"`              // false: routed (the site has a route to the overlay)
	SiteConnections bool     `json:"site_connections"` // new connections from the site into the overlay are permitted
}

// snapshot is the event (without its name) of a status of the agent and the routing.json of the agent (nil: none).
func snapshot(st *localv1.GetStatusResponse, rf *gateway.File, now time.Time) Event {
	e := Event{Version: Version, Time: now.UTC(), Device: st.GetDeviceName(), Network: st.GetNetworkName(),
		Connected: !st.GetNotJoined() && st.GetNebulaRunning() && st.GetDisconnectedMs() == 0}
	for _, c := range st.GetCertificates() {
		if c.GetInUse() {
			e.Addresses = slices.Clone(c.GetAddresses())
		}
	}
	if x := st.GetExit(); x.GetActive() != "" {
		e.Exit = &Exit{Name: x.GetActive(), KillSwitch: x.GetKillSwitch(), BlockLocalNetwork: x.GetBlockLocalNetwork(),
			FirewallMode: x.GetFirewallMode()}
	}
	if rf != nil {
		e.Interface = rf.Dev
		if len(rf.Routes) > 0 || rf.Exit {
			g := &Gateway{Overlay: slices.Clone(rf.Overlay), ExitNode: rf.Exit}
			for _, r := range rf.Routes {
				g.Routes = append(g.Routes, Route{Name: r.Name, Networks: slices.Clone(r.CIDRs), NAT: !r.Routed,
					SiteConnections: r.SiteConnections})
			}
			e.Gateway = g
		}
	}
	return e
}

// changes returns the events from prev to cur in their order: disconnected first, connected last (a hook then sees
// the new addresses, routes and exit node before connected). prev nil: start.
func changes(prev, cur *Event) []string {
	if prev == nil {
		return []string{EventStart}
	}
	var out []string
	if prev.Connected && !cur.Connected {
		out = append(out, EventDisconnected)
	}
	if !slices.Equal(prev.Addresses, cur.Addresses) {
		out = append(out, EventAddresses)
	}
	if !gatewayEqual(prev.Gateway, cur.Gateway) || prev.Interface != cur.Interface {
		out = append(out, EventRoutes)
	}
	if !exitEqual(prev.Exit, cur.Exit) {
		out = append(out, EventExit)
	}
	if !prev.Connected && cur.Connected {
		out = append(out, EventConnected)
	}
	return out
}

func exitEqual(a, b *Exit) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func gatewayEqual(a, b *Gateway) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.ExitNode == b.ExitNode && slices.Equal(a.Overlay, b.Overlay) &&
		slices.EqualFunc(a.Routes, b.Routes, func(x, y Route) bool {
			return x.Name == y.Name && x.NAT == y.NAT && x.SiteConnections == y.SiteConnections &&
				slices.Equal(x.Networks, y.Networks)
		})
}

// labelRE is a DNS label: the names of devices, networks and exit nodes.
var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// check refuses an event with a value of the agent that is not a name or an address (S-247, SR-2026-12-10): the
// status comes from the agent, an account without privileges, and the hooks of root use the values (for example in
// nft rules). The values of routing.json are checked by gateway.Parse.
func (e *Event) check() error {
	for _, n := range []struct{ what, v string }{{"device", e.Device}, {"network", e.Network}} {
		if n.v != "" && !labelRE.MatchString(n.v) {
			return fmt.Errorf("the %s name %q is not a DNS label", n.what, n.v)
		}
	}
	if e.Exit != nil && !labelRE.MatchString(e.Exit.Name) {
		return fmt.Errorf("the exit node %q is not a DNS label", e.Exit.Name)
	}
	if e.Exit != nil && e.Exit.FirewallMode != "" {
		if _, err := gateway.ParseMode(e.Exit.FirewallMode); err != nil {
			return err
		}
	}
	for _, a := range e.Addresses {
		if ip, err := netip.ParseAddr(a); err == nil && ip.String() == a {
			continue
		}
		if p, err := netip.ParsePrefix(a); err != nil || p.String() != a {
			return fmt.Errorf("the address %q is not an IP address", a)
		}
	}
	return nil
}
