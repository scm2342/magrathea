package policy

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Grant is one element of the effects: the destination host accepts the source principal (a group, a per-user
// group or a certificate name) at a protocol and port range. The effects are calculated at the level of the
// principals that the certificates carry, not for each pair of devices: with 100,000 devices, a rule from any to
// any would give 10^10 pairs. A change of the members of a principal is a changed certificate (Effects.Certs).
type Grant struct {
	Host      string // destination host ID
	Principal string // group:<g> or host:<certificate name>
	Proto     string
	Port      string
	LocalCIDR string // a network of a route on a gateway (plans/24); empty: the host itself
}

func (g Grant) String() string {
	return g.Host + " accepts " + displayPrincipal(g.Principal) + " " + portText(g.Proto, g.Port) + g.to()
}

// displayPrincipal is the principal as the policy names it: the per-user group of the certificate (group:u:alice)
// is user:alice. Only for the texts of the review: the effects hash keeps Principal (Grant.key), so that it is the
// same on all releases. A group of the policy can not start with "u:" (a group name is a DNS label).
func displayPrincipal(p string) string {
	if login, ok := strings.CutPrefix(p, "group:"+userPrefix); ok {
		return "user:" + login
	}
	return p
}

func (g Grant) to() string {
	if g.LocalCIDR == "" {
		return ""
	}
	return " to " + g.LocalCIDR
}

// Effects is the reachability diff of a change (plans/11, plans/17).
type Effects struct {
	Added   []Grant
	Removed []Grant
	Hosts   []string // IDs of the hosts whose configuration changes (also new and removed hosts)
	Certs   []string // IDs of the hosts whose operational certificate changes (name, groups, operational or not)
}

// Empty reports whether the change has no effect.
func (e *Effects) Empty() bool {
	return len(e.Added) == 0 && len(e.Removed) == 0 && len(e.Hosts) == 0 && len(e.Certs) == 0
}

// Diff calculates the effects of the change from (oldOut, oldModel) to (newOut, newModel).
func Diff(oldModel *Model, oldOut *Output, newModel *Model, newOut *Output) *Effects {
	e := &Effects{}
	grants := func(o *Output) map[Grant]bool {
		set := map[Grant]bool{}
		for id, hc := range o.Hosts {
			for _, r := range hc.Firewall.Inbound {
				set[Grant{Host: id, Principal: r.principal(), Proto: r.Proto, Port: r.Port, LocalCIDR: r.LocalCIDR}] = true
			}
		}
		return set
	}
	before, after := grants(oldOut), grants(newOut)
	for g := range after {
		if !before[g] {
			e.Added = append(e.Added, g)
		}
	}
	for g := range before {
		if !after[g] {
			e.Removed = append(e.Removed, g)
		}
	}
	sortGrants(e.Added)
	sortGrants(e.Removed)

	ids := map[string]bool{}
	for id := range oldOut.Hosts {
		ids[id] = true
	}
	for id := range newOut.Hosts {
		ids[id] = true
	}
	for id := range ids {
		a, b := oldOut.Hosts[id], newOut.Hosts[id]
		if a == nil || b == nil || a.Hash() != b.Hash() {
			e.Hosts = append(e.Hosts, id)
		}
	}
	sort.Strings(e.Hosts)

	certs := func(m *Model) map[string]string {
		out := map[string]string{}
		for _, h := range m.Hosts {
			if h.Operational {
				g := slices.Clone(h.Groups)
				sort.Strings(g)
				out[h.ID] = h.CertName + "\x00" + strings.Join(g, ",")
				for _, n := range h.UnsafeNetworks { // a gateway (plans/24)
					out[h.ID] += "\x00" + n.String()
				}
			}
		}
		return out
	}
	cb, ca := certs(oldModel), certs(newModel)
	for id := range ids { // Compile makes an output for each host of the model
		if cb[id] != ca[id] {
			e.Certs = append(e.Certs, id)
		}
	}
	sort.Strings(e.Certs)
	return e
}

func sortGrants(gs []Grant) {
	slices.SortFunc(gs, func(a, b Grant) int { return strings.Compare(a.key(), b.key()) })
}

func (g Grant) key() string {
	k := g.Host + "\x00" + g.Principal + "\x00" + g.Proto + "\x00" + g.Port
	if g.LocalCIDR != "" { // only then: the same hash as release 0.6 for the same grants
		k += "\x00" + g.LocalCIDR
	}
	return k
}

// Hash returns the effects hash (plans/16, plans/17): SHA-256 of a canonical text of the sorted diff, the changed
// hosts and the changed certificates, with the compiler version.
func (e *Effects) Hash() [32]byte {
	var b strings.Builder
	fmt.Fprintf(&b, "magrathea/v1/effects\x00compiler %d\n", CompilerVersion)
	for _, part := range []struct {
		name string
		gs   []Grant
	}{{"added", e.Added}, {"removed", e.Removed}} {
		fmt.Fprintf(&b, "%s %d\n", part.name, len(part.gs))
		for _, g := range part.gs {
			b.WriteString(g.key() + "\n")
		}
	}
	for _, part := range []struct {
		name string
		ids  []string
	}{{"hosts", e.Hosts}, {"certs", e.Certs}} {
		fmt.Fprintf(&b, "%s %d\n", part.name, len(part.ids))
		for _, id := range part.ids {
			b.WriteString(id + "\n")
		}
	}
	return sha256.Sum256([]byte(b.String()))
}

// Summary groups the diff for the review (plans/11): "group:developers gets tcp/22 on 14 hosts", "user:alice gets
// tcp/22 on 1 host".
func (e *Effects) Summary() []string {
	var out []string
	for _, part := range []struct {
		verb string
		gs   []Grant
	}{{"gets", e.Added}, {"loses", e.Removed}} {
		count := map[string]int{}
		for _, g := range part.gs {
			count[displayPrincipal(g.Principal)+" "+part.verb+" "+portText(g.Proto, g.Port)+g.to()]++
		}
		var lines []string
		for k, n := range count {
			hosts := "hosts"
			if n == 1 {
				hosts = "host"
			}
			lines = append(lines, fmt.Sprintf("%s on %d %s", k, n, hosts))
		}
		sort.Strings(lines)
		out = append(out, lines...)
	}
	return out
}
