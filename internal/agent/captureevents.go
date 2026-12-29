package agent

// The events of the underlay network for the local diagnostic capture (plan 75 step d): a poll of the interfaces each
// second on all platforms (no netlink: the same code everywhere, and one second is enough for a diagnosis). The Android
// app gives its events through the core (step f).

import (
	"net"
	"slices"
	"strings"
)

// ifaceInfo is the state of one interface.
type ifaceInfo struct {
	Up    bool     `json:"up"`
	Flags string   `json:"flags"`
	MTU   int      `json:"mtu"`
	Addrs []string `json:"addrs,omitempty"`
}

// ifaceEvent is one change of an interface.
type ifaceEvent struct {
	Event     string     `json:"event"` // interface-added, interface-removed, interface-changed
	Interface string     `json:"interface"`
	Before    *ifaceInfo `json:"before,omitempty"`
	After     *ifaceInfo `json:"after,omitempty"`
}

// interfaces reads the interfaces of the host (nil after an error).
func interfaces() map[string]ifaceInfo {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := map[string]ifaceInfo{}
	for _, i := range ifs {
		info := ifaceInfo{Up: i.Flags&net.FlagUp != 0, Flags: i.Flags.String(), MTU: i.MTU}
		if as, err := i.Addrs(); err == nil {
			for _, a := range as {
				info.Addrs = append(info.Addrs, a.String())
			}
			slices.Sort(info.Addrs)
		}
		out[i.Name] = info
	}
	return out
}

// ifaceEvents compares two states of the interfaces (the names sorted).
func ifaceEvents(before, after map[string]ifaceInfo) []ifaceEvent {
	var names []string
	for n := range before {
		names = append(names, n)
	}
	for n := range after {
		if _, ok := before[n]; !ok {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	var out []ifaceEvent
	for _, n := range names {
		b, inB := before[n]
		a, inA := after[n]
		switch {
		case !inB:
			out = append(out, ifaceEvent{Event: "interface-added", Interface: n, After: &a})
		case !inA:
			out = append(out, ifaceEvent{Event: "interface-removed", Interface: n, Before: &b})
		case b.Up != a.Up || b.Flags != a.Flags || b.MTU != a.MTU || strings.Join(b.Addrs, ",") != strings.Join(a.Addrs, ","):
			out = append(out, ifaceEvent{Event: "interface-changed", Interface: n, Before: &b, After: &a})
		}
	}
	return out
}
