//go:build !magrathea_agent

package main

import (
	"bufio"
	"os"
	"regexp"
	"strings"
	"testing"
)

// legacyProposeNames are the propose tools from before the rule of plan 67 §6 (MCP-16) whose name is not the words of
// their CLI command. They stay: a client permission names the tools, and a rename breaks it without a message.
var legacyProposeNames = map[string]bool{
	"propose_access_requests": true, "propose_debug_session_off": true, "propose_device_confirm": true,
	"propose_device_revoke": true, "propose_device_settings": true, "propose_exit_node": true,
	"propose_exit_node_remove": true, "propose_feature_settings": true, "propose_group_users": true,
	"propose_idle_defaults": true, "propose_idp_scim_token_remove": true, "propose_join_token": true,
	"propose_node_settings": true, "propose_path_reports": true, "propose_policy": true,
	"propose_reports_service_off": true, "propose_route": true, "propose_setting": true,
	"propose_unmanaged_add": true, "propose_wireguard_peer": true, "propose_wireguard_peer_add": true,
}

// TestProposeToolNames (MCP-16, plan 67 §6): the propose tool of a CLI command is propose_ and the words of the
// command without admin (a hyphen is an underscore; the fixed last words, for example on or off, can be an input),
// or a name of legacyProposeNames.
func TestProposeToolNames(t *testing.T) {
	f, err := os.Open("frontends.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fixed := map[string]bool{"on": true, "off": true, "approve": true, "reject": true, "all": true,
		"profiles": true, "low": true, "medium": true, "high": true, "critical": true}
	tool := regexp.MustCompile(`\bpropose_[a-z0-9_]+`)
	used := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if strings.HasPrefix(sc.Text(), "#") || len(cols) < 4 {
			continue
		}
		name := tool.FindString(cols[3])
		if name == "" {
			continue
		}
		words := strings.Fields(strings.TrimPrefix(cols[0], "admin "))
		full := "propose_" + strings.ReplaceAll(strings.Join(words, "_"), "-", "_")
		for len(words) > 1 && fixed[words[len(words)-1]] {
			words = words[:len(words)-1]
		}
		short := "propose_" + strings.ReplaceAll(strings.Join(words, "_"), "-", "_")
		switch {
		case name == full || name == short:
		case legacyProposeNames[name]:
			used[name] = true
		default:
			t.Errorf("%s: the tool %s is not %s (plan 67 §6)", cols[0], name, short)
		}
	}
	for name := range legacyProposeNames {
		if !used[name] {
			t.Errorf("legacyProposeNames has %s, which no command needs", name)
		}
	}
}
