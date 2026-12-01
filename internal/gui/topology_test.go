package gui

import (
	"context"
	"strings"
	"testing"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
)

func (f *fake) Paths(context.Context) (*apiv1.ListPathsResponse, error) {
	return &apiv1.ListPathsResponse{Paths: []*apiv1.LivePath{{From: "laptop", To: "nas", Kind: "relay", Relay: "n1",
		Source: "node", Reporter: "n1", SeenMs: 1}, {From: "phone", To: "web", Kind: "direct", Source: "device",
		Reporter: "n1", SeenMs: 1}}}, nil
}

func (f *fake) Explain(_ context.Context, from, to, proto string, port uint32) (*apiv1.ExplainReachabilityResponse, error) {
	return &apiv1.ExplainReachabilityResponse{Allowed: true, Reason: "from " + from + " to " + to + " " + proto,
		PolicyLines: []*apiv1.PolicyLine{{Line: 12, Text: "allow group:dev -> laptop tcp/5432"}}, Revision: 7}, nil
}

// TestTopologyPage (release 0.25, plan 34, level 2): the drawing of the topology (SVG, no script), the hosts of the
// groups, and the explanation of the path between two hosts.
func TestTopologyPage(t *testing.T) {
	e := newEnv(t)
	e.login()
	e.f.session = true
	body := e.req("GET", "/topology", nil, nil).Body.String()
	for _, want := range []string{"<svg", `href="#group-`, "gateway 192.168.2.0/24", "The path between two hosts"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	if !strings.Contains(body, "laptop -&gt; nas: via n1 (server node n1") {
		t.Error("no live path")
	}
	if strings.Contains(body, "<script>") {
		t.Error("an inline script")
	}
	// Level 4 (release 0.27): the graph of the live paths, a link for each host, and the filter.
	for _, want := range []string{`class="topology live"`, `class="path relay"`, `class="path direct unverified"`,
		`href="?focus=laptop#live"`, "The paths as a list (2)"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	body = e.req("GET", "/topology?focus=phone", nil, nil).Body.String()
	if !strings.Contains(body, "phone -&gt; web") || strings.Contains(body, "laptop -&gt; nas") ||
		!strings.Contains(body, "The paths as a list (1)") || !strings.Contains(body, "All paths</a>") {
		t.Errorf("the filter by host: %s", body)
	}
	body = e.req("GET", "/topology?focus=nobody", nil, nil).Body.String()
	if !strings.Contains(body, "No live paths for this filter yet.") {
		t.Errorf("an empty filter: %s", body)
	}
	body = e.req("GET", "/topology?from=phone&to=laptop&proto=tcp&port=5432", nil, nil).Body.String()
	if !strings.Contains(body, "Permitted") || !strings.Contains(body, "12: allow group:dev") {
		t.Errorf("the explanation: %s", body)
	}
}
