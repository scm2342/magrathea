package topology

import (
	"strings"
	"testing"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

func livePaths(now time.Time) []*apiv1.LivePath {
	ms := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	return []*apiv1.LivePath{
		// laptop - nas: the device report (direct) and the node (relay); the node has priority.
		{From: "laptop", To: "nas", Kind: "direct", SeenMs: ms(10 * time.Second), Source: "device", Reporter: "n1"},
		{From: "nas", To: "laptop", Kind: "relay", Relay: "n1", SeenMs: ms(time.Minute), Source: "node", Reporter: "n1"},
		{From: "n1", To: "web", Kind: "direct", SeenMs: ms(time.Minute), Source: "node", Reporter: "n1"},
		{From: "phone", To: "web", Kind: "direct", SeenMs: ms(20 * time.Minute), Source: "device", Reporter: "n2", Stale: true},
		{From: "evil\"<x>", To: "web", Kind: "direct", SeenMs: ms(time.Minute), Source: "device", Reporter: "n2"},
	}
}

func liveMap() *Map {
	return &Map{
		Nodes:     []Node{{Name: "n1", Voter: true, Relay: true}, {Name: "n2", Voter: true}},
		Groups:    []Group{{Name: "home", Devices: []string{"laptop", "nas", "phone"}}, {Name: "servers", Devices: []string{"web", "nas"}}},
		Ungrouped: []string{"evil\"<x>"},
	}
}

func TestLiveGraph(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	g := Live(livePaths(now), liveMap(), now)
	if len(g.Edges) != 4 {
		t.Fatalf("edges: %+v", g.Edges)
	}
	e := g.Edges[1] // by name: evil"<x> – web, laptop – nas, ...
	if e.From != "laptop" || e.To != "nas" || e.Relay != "n1" || !e.Verified {
		t.Fatalf("the node report must win: %+v", e)
	}
	var hosts []string
	for _, h := range g.Hosts {
		hosts = append(hosts, h.Name+"/"+h.Group)
	}
	// The order: by group (the first by name), then by name; without a group at the end. n1 is a server node.
	if got, want := strings.Join(hosts, " "), "laptop/home nas/home phone/home web/servers evil\"<x>/"; got != want {
		t.Fatalf("ring: %q, want %q", got, want)
	}
	if strings.Join(g.Nodes, " ") != "n1" {
		t.Fatalf("nodes: %v", g.Nodes)
	}
	svg := g.SVG(func(h string) string { return "/topology?focus=" + h })
	for _, want := range []string{`class="path relay"`, `class="path direct stale unverified"`, `evil&#34;&lt;x&gt;`,
		`laptop – nas: via n1 (server node n1; 1m0s ago)`} {
		if !strings.Contains(svg, want) {
			t.Errorf("SVG without %q:\n%s", want, svg)
		}
	}
	if strings.Contains(svg, `"<x>`) {
		t.Errorf("a name is not escaped:\n%s", svg)
	}
	// The same input gives the same drawing (the update each 5 s does not move the hosts).
	if again := Live(livePaths(now), liveMap(), now).SVG(func(h string) string { return "/topology?focus=" + h }); again != svg {
		t.Error("the drawing is not stable")
	}
	dot := g.DOT()
	for _, want := range []string{`"laptop" -- "n1" -- "nas" [style=dashed`, `"n1" [shape=box`, `label="home"`,
		`"evil\"<x>"`, `color=grey, penwidth=0.5`} {
		if !strings.Contains(dot, want) {
			t.Errorf("DOT without %q:\n%s", want, dot)
		}
	}
}

func TestLiveFilter(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	m := liveMap()
	if got := len(FilterPaths(livePaths(now), m, Filter{Host: "web"})); got != 3 {
		t.Errorf("host web: %d paths", got)
	}
	if got := len(FilterPaths(livePaths(now), m, Filter{Host: "n1"})); got != 2 { // n1 as an end and as the relay
		t.Errorf("host n1: %d paths", got)
	}
	if got := len(FilterPaths(livePaths(now), m, Filter{Group: "servers"})); got != 5 {
		t.Errorf("group servers: %d paths", got)
	}
	if got := len(FilterPaths(livePaths(now), m, Filter{Group: "(no group)"})); got != 1 {
		t.Errorf("no group: %d paths", got)
	}
	if got := len(FilterPaths(livePaths(now), m, Filter{Group: "home", Host: "phone"})); got != 1 {
		t.Errorf("home and phone: %d paths", got)
	}
}

func TestLiveTooMany(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	var paths []*apiv1.LivePath
	for i := range MaxLiveHosts + 1 {
		paths = append(paths, &apiv1.LivePath{From: "n1", To: "h" + string(rune('a'+i%26)) + strings.Repeat("x", i/26),
			Kind: "direct", Source: "node", Reporter: "n1", SeenMs: now.UnixMilli()})
	}
	g := Live(paths, nil, now)
	if !g.TooMany || g.SVG(nil) != "" {
		t.Fatalf("a graph of %d hosts must ask for a filter", len(g.Hosts)+len(g.Nodes))
	}
	if !strings.Contains(g.DOT(), `"ha" -- "n1"`) {
		t.Error("DOT has no limit")
	}
}
