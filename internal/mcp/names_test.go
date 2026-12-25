package mcp

import (
	"context"
	"strings"
	"testing"
)

// legacyReadNames are the names of the read tools from before the rule of plan 67 §6 (MCP-16). They stay: a client
// permission names the tools, and a rename breaks it without a message. A new read tool is list_<things> or
// get_<thing>.
var legacyReadNames = map[string]bool{
	"approvals_status": true, "backup_status": true, "config_status": true, "consent_export": true,
	"consent_list_documents": true, "consent_status": true, "debug_compare_with_expected": true,
	"debug_get_logs": true, "debug_get_metrics": true, "debug_get_network": true, "debug_get_state": true,
	"debug_list_clients": true, "device_status": true, "explain_reachability": true, "export_config": true,
	"plan_config": true, "preview_policy": true, "read_documentation": true, "search_documentation": true,
	"reports_aggregates": true, "reports_device": true, "tail_logs": true, "whoami": true,
}

// TestToolNames (MCP-16, plan 67 §6): each tool is list_*, get_* or propose_*, or a name of legacyReadNames; each
// name of legacyReadNames is a tool (the list does not grow and does not keep old names).
func TestToolNames(t *testing.T) {
	cs := connect2(t, &fake{}, Options{})
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tool := range res.Tools {
		seen[tool.Name] = true
		ok := strings.HasPrefix(tool.Name, "list_") || strings.HasPrefix(tool.Name, "get_") ||
			strings.HasPrefix(tool.Name, "propose_")
		if !ok && !legacyReadNames[tool.Name] {
			t.Errorf("%s: a new read tool is list_<things> or get_<thing> (plan 67 §6)", tool.Name)
		}
	}
	for name := range legacyReadNames {
		if !seen[name] {
			t.Errorf("legacyReadNames has %s, which is not a tool", name)
		}
	}
}
