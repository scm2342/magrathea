package mcp

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// inputSchemas are the input schemas of the tools by name (as a client reads them).
func inputSchemas(t *testing.T) map[string]map[string]any {
	t.Helper()
	cs := connect2(t, &fake{}, Options{})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]any{}
	for _, tool := range res.Tools {
		m, _ := tool.InputSchema.(map[string]any)
		out[tool.Name] = m
	}
	return out
}

func schemaProps(s map[string]any) []string {
	p, _ := s["properties"].(map[string]any)
	var names []string
	for n := range p {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func schemaRequired(s map[string]any) []string {
	r, _ := s["required"].([]any)
	var names []string
	for _, n := range r {
		names = append(names, fmt.Sprint(n))
	}
	return names
}

func schemaEnum(s map[string]any, field string) []string {
	p, _ := s["properties"].(map[string]any)
	f, _ := p[field].(map[string]any)
	if items, ok := f["items"].(map[string]any); ok {
		f = items
	}
	e, _ := f["enum"].([]any)
	var vals []string
	for _, v := range e {
		vals = append(vals, fmt.Sprint(v))
	}
	return vals
}

// TestInputTypes (MCP-09, plan 67 B24): one input type for each tool with only its fields, and the subject required.
func TestInputTypes(t *testing.T) {
	s := inputSchemas(t)
	for _, c := range []struct {
		tool     string
		props    string
		required string
	}{
		{"get_metrics", "node prefix", ""},
		{"tail_logs", "component level limit node", ""},
		{"get_traces", "limit node prefix", ""},
		{"propose_device_idle", "confirm device idle", "device"},
		{"propose_user_idle", "confirm idle user", "user"},
		{"propose_profile_idle", "confirm idle profile", "profile"},
		{"propose_group_idle", "confirm group idle", "group"},
	} {
		if got := strings.Join(schemaProps(s[c.tool]), " "); got != c.props {
			t.Errorf("%s: the fields %q, want %q", c.tool, got, c.props)
		}
		if got := strings.Join(schemaRequired(s[c.tool]), " "); got != c.required {
			t.Errorf("%s: required %q, want %q", c.tool, got, c.required)
		}
	}
}

// TestInputEnums (MCP-09, plan 67 B24, checklist rule 10): a field with a closed set of values has an enum.
func TestInputEnums(t *testing.T) {
	s := inputSchemas(t)
	for _, c := range []struct{ tool, field, values string }{
		{"tail_logs", "level", "debug info warn error"},
		{"debug_get_logs", "level", "debug info warn error"},
		{"propose_dns_record_add", "type", "A AAAA CNAME"},
		{"propose_join_token", "mode", "auto auto-restricted holding approval"},
		{"propose_profile_put", "mode", "auto auto-restricted holding approval"},
		{"propose_wireguard_peer", "action", "renew renew_all rekey revoke approve"},
		{"propose_service_gate", "mode", "off profiles all"},
		{"propose_exit_offer", "kill_switch", "default on off"},
		{"propose_setting", "rule", "simple advanced locked"},
		{"propose_idp_membership", "decision", "approve reject"},
		{"list_proposals", "state", "proposed conflict applied rejected expired"},
		{"propose_device_settings", "restricted_for_users", "on off"},
		{"propose_service_offer", "approval", "admin none"},
		{"propose_wireguard_offer", "approval", "admin none"},
		{"propose_k8s_cluster_put", "publish", "auto approval"},
		{"propose_k8s_cluster_put", "gateway_api", "on off"},
	} {
		if got := strings.Join(schemaEnum(s[c.tool], c.field), " "); got != c.values {
			t.Errorf("%s.%s: enum %q, want %q", c.tool, c.field, got, c.values)
		}
	}
	if e := schemaEnum(s["list_devices"], "state"); !slices.Contains(e, "current") || !slices.Contains(e, "waiting") {
		t.Errorf("list_devices.state: enum %q", e)
	}
}

// TestInputEnumRefused: a value outside the enum is refused before the tool runs.
func TestInputEnumRefused(t *testing.T) {
	cs := connect2(t, &fake{}, Options{})
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "tail_logs",
		Arguments: map[string]any{"level": "verbose"}})
	if err == nil && !res.IsError {
		t.Fatal("level verbose: accepted")
	}
}
