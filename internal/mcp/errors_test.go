package mcp

import (
	"strings"
	"testing"
)

// TestErrorsNameTheObject (MCP-11): an error about an unknown object quotes its name and names the tool that
// lists the valid values.
func TestErrorsNameTheObject(t *testing.T) {
	cs := connect2(t, &fake{}, Options{})
	for _, c := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"propose_route_remove", map[string]any{"name": "lab"}, `no route "lab" (list_routes shows the routes)`},
		{"propose_exit_node_remove", map[string]any{"name": "us-1"},
			`no exit node "us-1" (list_exit_nodes shows the exit nodes)`},
		{"propose_dns_record_remove", map[string]any{"name": "wiki"},
			`no DNS record "wiki" (list_dns_records shows the records)`},
		{"propose_wireguard_bridge_remove", map[string]any{"name": "office"},
			`no WireGuard bridge "office" (list_wireguard shows the bridges)`},
		{"propose_profile_idle", map[string]any{"profile": "labs", "idle": "60d"},
			`no profile "labs" (list_profiles shows the profiles)`},
		{"explain_reachability", map[string]any{"from": "a", "to": "b", "proto": "tcp", "port": 70000},
			"port 70000: the range is 0 to 65535"},
	} {
		got, isErr := call(t, cs, c.tool, c.args)
		if !isErr || !strings.Contains(got, c.want) {
			t.Errorf("%s: %v %q, want %q", c.tool, isErr, got, c.want)
		}
	}
}
