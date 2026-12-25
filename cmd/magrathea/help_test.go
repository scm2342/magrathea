package main

import (
	"bytes"
	"strings"
	"testing"
)

// helpOf is the output of magrathea <args> -h.
func helpOf(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(append(args, "-h"), &out, &errb); code != 0 {
		t.Fatalf("%q -h: code %d, %s", args, code, errb.String())
	}
	return out.String()
}

// TestCommandSentences (CLI-03, plan 67 B20): the help of each command of a person has its usage line and a
// sentence about its effect, not only "usage: magrathea <command> [flags]".
func TestCommandSentences(t *testing.T) {
	root := commands()
	for _, c := range []string{"join", "up", "down", "status", "connect", "disconnect", "forget", "install",
		"uninstall", "login", "logout", "whoami", "gui", "tui", "mcp", "docs"} {
		if root.sub(c) == nil {
			continue // not in this build
		}
		h := helpOf(t, c)
		text, _, _ := strings.Cut(h, "\nFlags:")
		lines := strings.Split(strings.TrimSpace(text), "\n")
		if len(lines) < 3 || strings.TrimSpace(lines[0]) == "usage: magrathea "+c+" [flags]" {
			t.Errorf("magrathea %s -h has no usage line and sentence:\n%s", c, h)
		}
	}
	if root.sub("join") == nil {
		return
	}
	h := helpOf(t, "join")
	for _, w := range []string{"MGJ1", "stdin", "join link", "-name", "-idp"} {
		if !strings.Contains(h, w) {
			t.Errorf("join -h without %q:\n%s", w, h)
		}
	}
	for _, w := range []string{"-join-fd", "-agent-only", "-nebula-socket-group"} { // the flags of wrappers
		if strings.Contains(h, w) {
			t.Errorf("join -h shows the wrapper flag %s:\n%s", w, h)
		}
	}
}

// TestOverviewColumn (CLI-15, plan 67 B20): each command of magrathea -h has its own column, and gateway shows all
// its commands.
func TestOverviewColumn(t *testing.T) {
	var b bytes.Buffer
	usage(&b)
	for _, l := range strings.Split(b.String(), "\n") {
		if !strings.HasPrefix(l, "  ") || strings.HasPrefix(l, "   ") {
			continue
		}
		name := strings.Fields(l)[0]
		if len(l) < 14 || strings.TrimSpace(l[2:13]) != name || l[13] == ' ' {
			t.Errorf("the line of %s is not in the columns: %q", name, l)
		}
	}
	if strings.Contains(b.String(), "  gateway ") && !strings.Contains(b.String(), "gateway release") {
		t.Error("the overview does not have gateway release")
	}
}
