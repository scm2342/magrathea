package topology

// The live paths as a graph (release 0.27, plan 34, level 4; questions 234 to 236): the server nodes in the center,
// the hosts on a ring around them in a fixed order (by group, then by name), so that the update of the page each 5 s
// does not move them. The web GUI draws the graph as SVG on the server (no script: the CSP of the GUI); the CLI writes
// it for Graphviz (admin paths -dot).

import (
	"cmp"
	"fmt"
	"html"
	"math"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

// MaxLiveHosts is the largest number of hosts that the graph draws. A larger graph asks for a filter.
const MaxLiveHosts = 60

// Filter selects the live paths: Host keeps the paths with the host at one end or as the relay; Group keeps the
// paths with a host of the group at one end. Empty fields select all.
type Filter struct {
	Host  string
	Group string
}

// Empty is true when the filter selects all paths.
func (f Filter) Empty() bool { return f.Host == "" && f.Group == "" }

// FilterPaths returns the paths that the filter selects (in their order). m gives the groups; it can be nil.
func FilterPaths(paths []*apiv1.LivePath, m *Map, f Filter) []*apiv1.LivePath {
	if f.Empty() {
		return paths
	}
	var members map[string]bool
	if f.Group != "" {
		members = map[string]bool{}
		for _, g := range m.groups() {
			if g.Name == f.Group {
				for _, h := range append(slices.Clone(g.Devices), g.Nodes...) {
					members[h] = true
				}
			}
		}
		if f.Group == ungroupedName {
			for _, h := range m.ungrouped() {
				members[h] = true
			}
		}
	}
	var out []*apiv1.LivePath
	for _, p := range paths {
		if f.Host != "" && p.GetFrom() != f.Host && p.GetTo() != f.Host && p.GetRelay() != f.Host {
			continue
		}
		if members != nil && !members[p.GetFrom()] && !members[p.GetTo()] {
			continue
		}
		out = append(out, p)
	}
	return out
}

// ungroupedName is the name of the filter for the devices without a group.
const ungroupedName = "(no group)"

func (m *Map) groups() []Group {
	if m == nil {
		return nil
	}
	return m.Groups
}

func (m *Map) ungrouped() []string {
	if m == nil {
		return nil
	}
	return m.Ungrouped
}

// LiveGraph is the graph of the live paths: one edge for each pair of hosts.
type LiveGraph struct {
	Nodes   []string   // the server nodes (the center)
	Hosts   []LiveHost // the other hosts (the ring), in the order of the drawing
	Edges   []LiveEdge
	TooMany bool // more than MaxLiveHosts hosts: no drawing, the frontend asks for a filter
}

// LiveHost is a host on the ring, with its group (the first group by name; "" when it has no group).
type LiveHost struct {
	Name  string
	Group string
}

// LiveEdge is the path between two hosts (From < To by name, so that the two directions are one edge).
type LiveEdge struct {
	From, To string
	Relay    string // the server node of a relayed path; "" for a direct path
	Verified bool   // a server node saw it (else only the report of a device)
	Stale    bool
	Age      time.Duration
	Reporter string
	SameLAN  bool // release 0.28 (plan 36): a relayed pair of two hosts in one underlay network: should be direct
}

// Text is the edge for a title or a tooltip.
func (e LiveEdge) Text() string {
	path := "direct"
	if e.Relay != "" {
		path = "via " + e.Relay
	}
	src := "server node " + e.Reporter
	if !e.Verified {
		src = "report of a device, not verified"
	}
	s := e.From + " – " + e.To + ": " + path + " (" + src + "; " + ago(e.Age) + " ago"
	if e.Stale {
		s += ", stale"
	}
	if e.SameLAN {
		s += ", should be direct: the hosts are in one network"
	}
	return s + ")"
}

// better is true when the path a is better data than b for the same pair: not stale, seen by a server node, newer.
func better(a, b *apiv1.LivePath) bool {
	if a.GetStale() != b.GetStale() {
		return !a.GetStale()
	}
	if (a.GetSource() == "node") != (b.GetSource() == "node") {
		return a.GetSource() == "node"
	}
	return a.GetSeenMs() > b.GetSeenMs()
}

// Live makes the graph of the paths (filter them first with FilterPaths). m gives the server nodes and the groups;
// it can be nil (then only the relays and the reporters are known as server nodes).
func Live(paths []*apiv1.LivePath, m *Map, now time.Time) *LiveGraph {
	nodes := map[string]bool{}
	if m != nil {
		for _, n := range m.Nodes {
			nodes[n.Name] = true
		}
	}
	for _, p := range paths {
		if p.GetRelay() != "" {
			nodes[p.GetRelay()] = true
		}
		if p.GetReporter() != "" {
			nodes[p.GetReporter()] = true
		}
	}
	type pair struct{ a, b string }
	best := map[pair]*apiv1.LivePath{}
	var order []pair
	for _, p := range paths {
		a, b := p.GetFrom(), p.GetTo()
		if a == "" || b == "" || a == b {
			continue
		}
		if b < a {
			a, b = b, a
		}
		k := pair{a, b}
		if old, ok := best[k]; !ok {
			best[k] = p
			order = append(order, k)
		} else if better(p, old) {
			best[k] = p
		}
	}
	g := &LiveGraph{}
	seen := map[string]bool{}
	for _, k := range order {
		p := best[k]
		e := LiveEdge{From: k.a, To: k.b, Verified: p.GetSource() == "node", Stale: p.GetStale(), Reporter: p.GetReporter(),
			Age: max(now.Sub(time.UnixMilli(p.GetSeenMs())), 0)}
		if p.GetKind() == "relay" {
			e.Relay = p.GetRelay()
			e.SameLAN = p.GetShouldBeDirect()
		}
		g.Edges = append(g.Edges, e)
		for _, h := range []string{k.a, k.b, e.Relay} {
			if h != "" {
				seen[h] = true
			}
		}
	}
	slices.SortFunc(g.Edges, func(x, y LiveEdge) int { return cmp.Or(cmp.Compare(x.From, y.From), cmp.Compare(x.To, y.To)) })
	// The ring: by group (the first group of the host by name), then by name; the hosts without a group at the end.
	first := map[string]string{}
	for _, gr := range m.groups() {
		for _, h := range append(slices.Clone(gr.Devices), gr.Nodes...) {
			if old, ok := first[h]; !ok || gr.Name < old {
				first[h] = gr.Name
			}
		}
	}
	for h := range seen {
		if nodes[h] {
			g.Nodes = append(g.Nodes, h)
		} else {
			g.Hosts = append(g.Hosts, LiveHost{Name: h, Group: first[h]})
		}
	}
	slices.Sort(g.Nodes)
	slices.SortFunc(g.Hosts, func(x, y LiveHost) int {
		if (x.Group == "") != (y.Group == "") {
			if x.Group == "" {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(x.Group, y.Group), cmp.Compare(x.Name, y.Name))
	})
	g.TooMany = len(g.Hosts)+len(g.Nodes) > MaxLiveHosts
	return g
}

type point struct{ x, y float64 }

// The sizes of the drawing of the live paths (pixels).
const (
	liveMargin  = 130 // room for the names outside the ring (left and right)
	liveMarginY = 40  // above and below the ring: the names are beside the hosts (GUI review 0.54: not too high)
	liveMinR    = 160
	liveHostArc = 46 // the room of one host on the ring
	liveNodeW   = 92
	liveNodeH   = 30
)

// SVG draws the graph. link gives the target of a click on a host ("" for no link); the names are escaped. An empty
// graph or a graph with TooMany is "".
func (g *LiveGraph) SVG(link func(host string) string) string {
	if g == nil || g.TooMany || len(g.Edges) == 0 {
		return ""
	}
	n := len(g.Hosts)
	r := max(liveMinR, float64(n)*liveHostArc/(2*math.Pi))
	c := point{r + liveMargin, r + liveMarginY}
	if len(g.Hosts) == 0 { // only server nodes
		c.y = liveNodeH * 2
	}
	pos := map[string]point{}
	for i, h := range g.Hosts {
		a := -math.Pi/2 + 2*math.Pi*float64(i)/float64(n)
		pos[h.Name] = point{c.x + r*math.Cos(a), c.y + r*math.Sin(a)}
	}
	// The server nodes: one in the center, more on a small circle (or in a row for two).
	nodeR := 0.0
	if len(g.Nodes) > 1 {
		nodeR = max(r*0.3, float64(len(g.Nodes))*(liveNodeW+10)/(2*math.Pi))
	}
	for i, name := range g.Nodes {
		a := -math.Pi/2 + 2*math.Pi*float64(i)/float64(len(g.Nodes))
		pos[name] = point{c.x + nodeR*math.Cos(a), c.y + nodeR*math.Sin(a)}
	}
	w, h := 2*c.x, 2*c.y
	if len(g.Hosts) == 0 {
		w, h = max(float64(len(g.Nodes))*(liveNodeW+20)+40, 300), c.y*2
		for i, name := range g.Nodes {
			pos[name] = point{40 + liveNodeW/2 + float64(i)*(liveNodeW+20), c.y}
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" class="topology live" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="group" aria-label="The live paths between the hosts">`,
		w, h, w, h)
	for _, e := range g.Edges {
		cls := "path"
		if e.Relay != "" {
			cls += " relay"
		} else {
			cls += " direct"
		}
		if e.Stale {
			cls += " stale"
		}
		if !e.Verified {
			cls += " unverified"
		}
		if e.SameLAN {
			cls += " lan" // release 0.28: should be direct
		}
		a, z := pos[e.From], pos[e.To]
		var d string
		if e.Relay != "" {
			// One curve from host to host that bends toward its relay, not two lines through it: lines through the
			// relay lie on the direct lines of the hosts to the relay and hide the relayed path.
			d = relayCurve(a, z, pos[e.Relay])
		} else if slices.Contains(g.Nodes, e.From) || slices.Contains(g.Nodes, e.To) {
			d = fmt.Sprintf("M%.1f %.1f L%.1f %.1f", a.x, a.y, z.x, z.y)
		} else {
			// A curve toward the center, so that the lines between hosts do not cross the server nodes.
			mid := point{(a.x + z.x) / 2, (a.y + z.y) / 2}
			ctl := point{mid.x + (c.x-mid.x)*0.5, mid.y + (c.y-mid.y)*0.5}
			d = fmt.Sprintf("M%.1f %.1f Q%.1f %.1f %.1f %.1f", a.x, a.y, ctl.x, ctl.y, z.x, z.y)
		}
		fmt.Fprintf(&b, `<g class="%s"><title>%s</title><path d="%s"/></g>`, cls, html.EscapeString(e.Text()), d)
	}
	open := func(name, label string) {
		if link != nil {
			if href := link(name); href != "" {
				fmt.Fprintf(&b, `<a href="%s" aria-label="%s">`, html.EscapeString(href), html.EscapeString(label))
				return
			}
		}
		b.WriteString(`<a>`)
	}
	relays := map[string]int{} // the relayed pairs of each server node
	for _, e := range g.Edges {
		if e.Relay != "" {
			relays[e.Relay]++
		}
	}
	for _, name := range g.Nodes {
		p := pos[name]
		if n := relays[name]; n > 0 {
			fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" class="note">relays %d</text>`, p.x,
				p.y+liveNodeH/2+14, n)
		}
		open(name, "server node "+name)
		fmt.Fprintf(&b, `<g class="node"><title>server node %s</title><rect x="%.1f" y="%.1f" width="%d" height="%d" rx="6"/>`,
			html.EscapeString(name), p.x-liveNodeW/2, p.y-liveNodeH/2, liveNodeW, liveNodeH)
		fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="middle" class="title">%s</text></g></a>`, p.x, p.y+4,
			html.EscapeString(clip(name, 12)))
	}
	for _, hst := range g.Hosts {
		p := pos[hst.Name]
		anchor, dx := "start", 12.0
		if p.x < c.x-1 {
			anchor, dx = "end", -12
		}
		title := hst.Name
		if hst.Group != "" {
			title += " (group " + hst.Group + ")"
		}
		open(hst.Name, title)
		fmt.Fprintf(&b, `<g class="host"><title>%s</title><circle cx="%.1f" cy="%.1f" r="7"/>`, html.EscapeString(title), p.x, p.y)
		fmt.Fprintf(&b, `<text x="%.1f" y="%.1f" text-anchor="%s">%s</text></g></a>`, p.x+dx, p.y+4, anchor,
			html.EscapeString(clip(hst.Name, 22)))
	}
	b.WriteString(`</svg>`)
	return b.String()
}

// relayCurve is the path of a relayed pair from a to z: a quadratic curve with its control point between the middle
// of a and z and the relay m. The curve leaves a and z at an angle to the lines a–m and z–m. When the middle is near
// the relay (two hosts on opposite sides), the control point moves to the side.
func relayCurve(a, z, m point) string {
	mid := point{(a.x + z.x) / 2, (a.y + z.y) / 2}
	ctl := point{mid.x + (m.x-mid.x)*0.6, mid.y + (m.y-mid.y)*0.6}
	if dx, dy := m.x-mid.x, m.y-mid.y; math.Hypot(dx, dy) < 30 {
		l := math.Max(math.Hypot(z.x-a.x, z.y-a.y), 1)
		ctl = point{mid.x - (z.y-a.y)/l*60, mid.y + (z.x-a.x)/l*60} // perpendicular to a–z
	}
	return fmt.Sprintf("M%.1f %.1f Q%.1f %.1f %.1f %.1f", a.x, a.y, ctl.x, ctl.y, z.x, z.y)
}

// DOT writes the graph for Graphviz (admin paths -dot): the server nodes as boxes, the hosts in a cluster for each
// group; a direct path is a solid edge, a relayed path two dashed edges through its relay, a stale path is grey, a
// path that only a device reported is thin. Unlike SVG, it has no limit of hosts.
func (g *LiveGraph) DOT() string {
	q := func(s string) string {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
	}
	var b strings.Builder
	b.WriteString("graph live_paths {\n  node [shape=ellipse];\n")
	for _, n := range g.Nodes {
		fmt.Fprintf(&b, "  %s [shape=box, style=bold];\n", q(n))
	}
	group, i := "\x00", 0
	for _, h := range g.Hosts {
		if h.Group != group {
			if group != "\x00" && group != "" {
				b.WriteString("  }\n")
			}
			group = h.Group
			if group != "" {
				fmt.Fprintf(&b, "  subgraph cluster_%d {\n    label=%s;\n", i, q(group))
				i++
			}
		}
		indent := "  "
		if group != "" {
			indent = "    "
		}
		fmt.Fprintf(&b, "%s%s;\n", indent, q(h.Name))
	}
	if group != "\x00" && group != "" {
		b.WriteString("  }\n")
	}
	for _, e := range g.Edges {
		var attrs []string
		if e.Relay != "" {
			attrs = append(attrs, "style=dashed")
		}
		if e.Stale {
			attrs = append(attrs, "color=grey")
		}
		if !e.Verified {
			attrs = append(attrs, "penwidth=0.5")
		}
		if e.SameLAN {
			attrs = append(attrs, "color=red") // release 0.28: should be direct
		}
		attrs = append(attrs, "tooltip="+q(e.Text()))
		a := strings.Join(attrs, ", ")
		if e.Relay != "" {
			fmt.Fprintf(&b, "  %s -- %s -- %s [%s];\n", q(e.From), q(e.Relay), q(e.To), a)
		} else {
			fmt.Fprintf(&b, "  %s -- %s [%s];\n", q(e.From), q(e.To), a)
		}
	}
	b.WriteString("}\n")
	return b.String()
}

// ago is the short age of a path, as admin.LivePathText: "1m", "3h", "2d" (at least 1m).
func ago(d time.Duration) string {
	switch {
	case d < time.Hour:
		return fmt.Sprintf("%dm", max(1, int(d.Minutes())))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
