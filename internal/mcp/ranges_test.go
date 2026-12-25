package mcp

import (
	"strings"
	"testing"
)

// TestRangesRefused (MCP-13): a value out of its range is refused with the range, not clamped without a note.
func TestRangesRefused(t *testing.T) {
	f := &fake{}
	cs := connect2(t, f, Options{})
	for _, c := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"propose_join_token", map[string]any{"valid_hours": 100000}, "valid_hours 100000: the range is 1 to 87600"},
		{"propose_join_token", map[string]any{"valid_hours": -1}, "valid_hours -1: the range is 1 to 87600"},
		{"propose_join_token", map[string]any{"uses": -2}, "uses -2: the range is 1 to 4294967295"},
		{"list_audit_events", map[string]any{"hours": 1000}, "hours 1000: the range is 1 to 720"},
		{"list_revisions", map[string]any{"limit": 101}, "limit 101: the range is 1 to 100"},
		{"tail_logs", map[string]any{"limit": 501}, "limit 501: the range is 1 to 500"},
		{"get_traces", map[string]any{"limit": -1}, "limit -1: the range is 1 to 500"},
		{"search_documentation", map[string]any{"query": "policy", "limit": 51}, "limit 51: the range is 1 to 50"},
		{"propose_dns_record_add", map[string]any{"name": "wiki", "type": "A", "value": "10.87.0.9", "ttl": 90000},
			"ttl 90000: the range is 1 to 86400"},
	} {
		f.proposed, f.token = nil, nil
		got, isErr := call(t, cs, c.tool, c.args)
		if !isErr || !strings.Contains(got, c.want) || f.proposed != nil || f.token != nil {
			t.Errorf("%s %v: %v %q, want %q", c.tool, c.args, isErr, got, c.want)
		}
	}
}

// TestProposedNamesReject (MCP-13): the status of a proposal names the command that rejects it.
func TestProposedNamesReject(t *testing.T) {
	cs := connect2(t, &fake{}, Options{})
	for tool, args := range map[string]map[string]any{
		"propose_policy":     {"text": "allow from any to device:db icmp\n"},
		"propose_join_token": {},
	} {
		out, isErr := call(t, cs, tool, args)
		if isErr || !strings.Contains(out, "magrathea change reject chg_") {
			t.Errorf("%s: %v %s", tool, isErr, out)
		}
	}
}
