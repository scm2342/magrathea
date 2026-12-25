//go:build !magrathea_agent

package main

import (
	"strings"
	"testing"
)

// nounsTogether returns the nouns of a usage text whose command lines are in more than one place (CLI-12).
func nounsTogether(text string) []string {
	var split []string
	seen, last := map[string]bool{}, ""
	for _, l := range strings.Split(text, "\n") {
		if !strings.HasPrefix(l, "  ") || strings.HasPrefix(l, "   ") {
			continue
		}
		n := strings.Fields(l)[0]
		if n != last && seen[n] {
			split = append(split, n)
		}
		seen[n], last = true, n
	}
	return split
}

// TestAdminUsageByNoun (CLI-12, plan 67 B20): the commands of one noun are together in magrathea admin -h, and the
// top of the text lists the nouns.
func TestAdminUsageByNoun(t *testing.T) {
	if split := nounsTogether(adminUsage); len(split) > 0 {
		t.Errorf("the commands of these nouns are in more than one place: %v", split)
	}
	if !strings.Contains(adminUsage, "magrathea admin <noun> -h") {
		t.Error("the usage does not name magrathea admin <noun> -h")
	}
}

// TestScopedAlternatives (CLI-16, plan 67 B20): the help of a command whose usage has alternatives on one line (a |
// b) shows the line of the command; each line of a usage has at most 120 characters.
func TestScopedAlternatives(t *testing.T) {
	root := commands()
	if root.sub("config") == nil {
		return
	}
	for _, c := range []struct{ args []string }{{[]string{"config", "withdraw"}}, {[]string{"config", "unmanage"}},
		{[]string{"config", "propose"}}} {
		h := helpOf(t, c.args...)
		if !strings.Contains(h, c.args[1]) {
			t.Errorf("%q -h does not show %s:\n%s", c.args, c.args[1], h)
		}
	}
	for name, u := range map[string]string{"admin": adminUsage, "change": changeUsage, "config": configUsage,
		"tray": trayUsage} {
		for _, l := range strings.Split(u, "\n") {
			if len([]rune(l)) > 120 {
				t.Errorf("%s: a line of %d characters: %q", name, len([]rune(l)), l)
			}
		}
	}
	if strings.Contains(adminUsage, "[-idle …]") {
		t.Error("the usage of user idle and profile idle has … in place of the values")
	}
}

// TestMCPShowHelp (MCP-15, plan 67 B19): the help of -show names all fields that email shows, as doc/admin/mcp.md.
func TestMCPShowHelp(t *testing.T) {
	if h := helpOf(t, "mcp"); !strings.Contains(h, "the email addresses of users") ||
		!strings.Contains(h, "the key of the IdP account") {
		t.Errorf("mcp -h:\n%s", h)
	}
}
