//go:build !magrathea_agent

package main

import (
	"bufio"
	"flag"
	"os"
	"sort"
	"strings"
	"testing"
)

// parityGapsAllowed: the known gaps of plan 55 (the value "gap") pass until the end of release 0.43; then each
// function is in all frontends or has an exception with its reason ("no: …").
const parityGapsAllowed = false

// wipGap permits the gaps of a feature in work only before its release: the commands with the prefix, while VERSION is
// the release of the feature (the next VERSION makes them errors again). Plan 56 step e: the CLI of the Kubernetes
// clusters first; the web GUI, the TUI and MCP follow in release 0.47.
func wipGap(path string) bool {
	if !strings.HasPrefix(path, "admin k8s ") {
		return false
	}
	v, err := os.ReadFile("../../VERSION")
	return err == nil && strings.TrimSpace(string(v)) == "0.47.0"
}

// leafCommands returns the commands of the tree without subcommands (not the hidden ones) and their flags.
func leafCommands() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	var walk func(c *command, path string)
	walk = func(c *command, path string) {
		if c.hidden {
			return
		}
		if len(c.subs) == 0 {
			flags := map[string]bool{}
			if c.setup != nil {
				fs := flag.NewFlagSet(path, flag.ContinueOnError)
				c.setup(fs, cmdIO{})
				fs.VisitAll(func(f *flag.Flag) { flags["-"+f.Name] = true })
			}
			out[path] = flags
		}
		for _, s := range c.subs {
			walk(s, strings.TrimSpace(path+" "+s.name))
		}
	}
	walk(commands(), "")
	return out
}

// TestFrontendParity (plan 55 §2): each command of the CLI has a line in frontends.txt with its place in the web
// GUI, the TUI and MCP: a location, "partial: <the missing flags>", "gap" (a known gap of plan 55) or "no: <reason>".
func TestFrontendParity(t *testing.T) {
	leaves := leafCommands()
	f, err := os.Open("frontends.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	seen := map[string]bool{}
	gaps := 0
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		if len(cols) != 4 {
			t.Errorf("frontends.txt:%d: %d columns, want 4 (command, gui, tui, mcp, separated by tabs)", n, len(cols))
			continue
		}
		path := cols[0]
		flags, ok := leaves[path]
		if !ok {
			t.Errorf("frontends.txt:%d: %q is not a command of the CLI", n, path)
			continue
		}
		if seen[path] {
			t.Errorf("frontends.txt:%d: %q again", n, path)
		}
		seen[path] = true
		for i, name := range []string{"gui", "tui", "mcp"} {
			v := strings.TrimSpace(cols[i+1])
			switch {
			case v == "":
				t.Errorf("frontends.txt:%d: %s of %q is empty", n, name, path)
			case v == "gap" && wipGap(path):
			case v == "gap":
				gaps++
			case strings.HasPrefix(v, "no: "):
				if len(strings.TrimSpace(strings.TrimPrefix(v, "no: "))) < 5 {
					t.Errorf("frontends.txt:%d: %s of %q: an exception without a reason", n, name, path)
				}
			case strings.HasPrefix(v, "partial: "):
				gaps++
				for _, w := range strings.Fields(strings.TrimPrefix(v, "partial: ")) {
					if strings.HasPrefix(w, "-") && !flags[strings.TrimRight(w, ",;")] {
						t.Errorf("frontends.txt:%d: %s of %q names the flag %s, which the command does not have", n,
							name, path, w)
					}
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	var missing []string
	for p := range leaves {
		if !seen[p] {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	for _, p := range missing {
		t.Errorf("the command %q has no line in frontends.txt: add its place in the web GUI, the TUI and MCP (plan 55)", p)
	}
	if gaps > 0 {
		if !parityGapsAllowed {
			t.Errorf("%d gaps and partial entries in frontends.txt (plan 55)", gaps)
		} else {
			t.Logf("%d known gaps and partial entries (plan 55)", gaps)
		}
	}
}

// TestOnlyInTheCLI (plan 55 §2): each command that the web GUI does not have ("no: …" in frontends.txt) is in the
// section "Only in the CLI" of doc/frontends.md (its first word, or its path).
func TestOnlyInTheCLI(t *testing.T) {
	doc, err := os.ReadFile("../../doc/frontends.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(doc), "\n## Only in the CLI\n")
	if !ok {
		t.Fatal("doc/frontends.md has no section \"Only in the CLI\"")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	f, err := os.Open("frontends.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if len(cols) != 4 || !strings.HasPrefix(cols[1], "no: ") {
			continue
		}
		path := cols[0]
		word, _, _ := strings.Cut(path, " ")
		if !strings.Contains(section, "`"+path+"`") && !strings.Contains(section, "`"+word+"`") {
			t.Errorf("%q is not in the web GUI, but not in the section \"Only in the CLI\" of doc/frontends.md", path)
		}
	}
}
