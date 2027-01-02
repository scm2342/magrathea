//go:build !magrathea_agent

package main

// The catalogue of the command palette of the TUI (plan 55 §4): the command tree of the CLI is the description of
// each operation. The TUI shows a form with the flags of the command; a read runs in this process, and a change runs
// as the CLI in the terminal.

import (
	"bytes"
	"context"
	"flag"
	"slices"
	"strings"

	"github.com/scm2342/magrathea/internal/tui"
)

// tuiHostCommands are the first words of the commands that are not in the palette: the commands of the host (plan 55
// §1), the client of a gatekeeper (the token of another system) and the proof of the device ID. TestTUICatalog compares
// them with the exceptions of the TUI in frontends.txt.
var tuiHostCommands = []string{"install", "uninstall", "up", "down", "service", "agent", "nebula", "hooks", "server",
	"signer", "edge", "root", "gateway", "completion", "licenses", "docs", "tray", "gui", "tui", "mcp", "nm-plugin",
	"help", "join", "backup", "k8s", "version", "monitor serve", "workload", "wgbridge", "services run",
	"services supervise", "reports service", "admin root set", "gatekeeper", "device"}

// tuiHasNot reports whether the command of the path is one of tuiHostCommands.
func tuiHasNot(path []string) bool {
	return slices.ContainsFunc(tuiHostCommands, func(h string) bool {
		return strings.HasPrefix(strings.Join(path, " ")+" ", h+" ")
	})
}

// tuiReadWords are the last words of the commands that only read: they run in the TUI.
var tuiReadWords = []string{"list", "show", "status", "plan", "test", "descriptor", "export", "sent", "reads", "device", "held"}

// tuiCatalog returns the commands of the palette. socket and dir are the flags of `magrathea tui`: the commands of
// a group with the same flags get them.
func tuiCatalog(dir, socket string) []tui.Command {
	var out []tui.Command
	var walk func(c *command, path, words []string, usages []string)
	walk = func(c *command, path, words []string, usages []string) {
		if c.hidden {
			return
		}
		fs := flag.NewFlagSet(strings.Join(path, " "), flag.ContinueOnError)
		if c.setup != nil {
			c.setup(fs, cmdIO{})
		}
		if c.usage != "" {
			usages = append(slices.Clone(usages), c.usage)
		}
		if len(c.subs) > 0 {
			// The flags of a group go before its subcommand (magrathea admin -socket … user list).
			if len(path) > 0 {
				if socket != "" && fs.Lookup("socket") != nil {
					words = append(words, "-socket", socket)
				}
				if dir != "" && fs.Lookup("dir") != nil && dir != clientDefaultDir() {
					words = append(words, "-dir", dir)
				}
			}
			for _, s := range c.subs {
				walk(s, append(slices.Clone(path), s.name), append(slices.Clone(words), s.name), usages)
			}
			return
		}
		if len(path) == 0 || tuiHasNot(path) {
			return
		}
		tc := tui.Command{Path: strings.Join(path, " "), Words: words, Area: area(path),
			Synopsis: synopsis(path, usages), Read: slices.Contains(tuiReadWords, path[len(path)-1])}
		fs.VisitAll(func(f *flag.Flag) {
			if f.Name == "yes" && hiddenFlags[fs]["yes"] { // -yes of the parent after the subcommand (yesBelow)
				return
			}
			b, ok := f.Value.(interface{ IsBoolFlag() bool })
			tc.Flags = append(tc.Flags, tui.Flag{Name: f.Name, Usage: f.Usage, Default: f.DefValue, Bool: ok && b.IsBoolFlag()})
		})
		out = append(out, tc)
	}
	walk(commands(), nil, nil, nil)
	slices.SortStableFunc(out, func(a, b tui.Command) int { return strings.Compare(a.Area, b.Area) })
	return out
}

// area is the group of a command in the palette: the first two words of an admin command, else the first word.
func area(path []string) string {
	if path[0] == "admin" && len(path) > 2 {
		return "admin " + path[1]
	}
	return path[0]
}

// synopsis finds the line of the command in the usage texts of its groups: the line that starts with the words of
// the path after the group (the last word can be one of the alternatives a|b|c). "" when no line matches.
func synopsis(path []string, usages []string) string {
	for i := len(usages) - 1; i >= 0; i-- {
		for _, line := range strings.Split(usages[i], "\n") {
			line = strings.TrimPrefix(strings.TrimSpace(line), "usage: magrathea ")
			if s, _, ok := strings.Cut(line, "   "); ok { // the help column
				line = strings.TrimSpace(s)
			}
			for start := 0; start < len(path); start++ {
				if matchPath(line, path[start:]) {
					return line
				}
			}
		}
	}
	return ""
}

// matchPath: the line starts with the words; a word of the line can be alternatives (suspend|activate|revoke).
func matchPath(line string, words []string) bool {
	fields := strings.Fields(line)
	if len(fields) < len(words) {
		return false
	}
	for i, w := range words {
		if !slices.Contains(strings.Split(fields[i], "|"), w) {
			return false
		}
	}
	return true
}

// tuiRunRead runs a read of the palette in this process, without input. The read ends with ctx (esc in the TUI).
func tuiRunRead(ctx context.Context, argv []string) (string, int) {
	var out bytes.Buffer
	code := commands().exec("magrathea", argv, cmdIO{stdin: strings.NewReader(""), stdout: &out, stderr: &out, ctx: ctx})
	return out.String(), code
}
