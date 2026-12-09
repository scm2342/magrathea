//go:build !magrathea_agent

package main

import (
	"bytes"
	"flag"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

type cmdPath struct {
	words []string
	c     *command
}

func walkCommands(c *command, words []string, out *[]cmdPath) {
	*out = append(*out, cmdPath{append([]string{}, words...), c})
	for _, s := range c.subs {
		walkCommands(s, append(words, s.name), out)
	}
}

// TestCommandSetup: the setup of each command only registers flags (the completion calls it without a client and
// without input), and each value list of the completion is of a flag that the command has.
func TestCommandSetup(t *testing.T) {
	var paths []cmdPath
	walkCommands(commands(), nil, &paths)
	for _, p := range paths {
		name := strings.Join(p.words, " ")
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: the setup does more than register flags: %v", name, r)
				}
			}()
			fs := p.c.describe()
			for flagName := range p.c.values {
				if fs.Lookup(flagName) == nil {
					t.Errorf("%s: values for the flag -%s, which it does not have", name, flagName)
				}
			}
		}()
	}
	if len(paths) < 100 {
		t.Errorf("only %d commands", len(paths))
	}
}

// usageCommands reads the command lines of a usage text: each line with an indent of two spaces is a command (its
// words, its flags and its arguments, up to two spaces before the description); a line with a larger indent that
// starts with [ or ( continues it. The list ends at the first line without an indent after the commands.
func usageCommands(usage string) map[string][]string {
	var synopses []string
	started := false
lines:
	for _, line := range strings.Split(usage, "\n") {
		indent := len(line) - len(strings.TrimLeft(line, " "))
		rest := strings.TrimSpace(line)
		switch {
		case indent == 2 && rest != "":
			started = true
			if i := strings.Index(rest, "  "); i >= 0 {
				rest = rest[:i]
			}
			synopses = append(synopses, rest)
		case indent > 2 && indent < 30 && len(synopses) > 0 && (rest[0] == '[' || rest[0] == '('):
			if i := strings.Index(rest, "  "); i >= 0 {
				rest = rest[:i]
			}
			synopses[len(synopses)-1] += " " + rest
		case indent == 0 && rest != "" && started:
			break lines
		}
	}
	word := regexp.MustCompile(`^[a-z][a-z0-9-]*(\|[a-z0-9-]+)*$`)
	flagRe := regexp.MustCompile(`(?:^|[\s\[(|])-([a-z][a-z0-9-]*)`)
	out := map[string][]string{}
	for _, s := range synopses {
		tokens := strings.Fields(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(s, "<x>"))
		i := 0
		for i < len(tokens) && word.MatchString(tokens[i]) {
			i++
		}
		var flags []string
		for _, m := range flagRe.FindAllStringSubmatch(strings.Join(tokens[i:], " "), -1) {
			flags = append(flags, m[1])
		}
		// a|b in a word: each alternative.
		paths := []string{""}
		for _, w := range tokens[:i] {
			var next []string
			for _, p := range paths {
				for _, alt := range strings.Split(w, "|") {
					next = append(next, strings.TrimSpace(p+" "+alt))
				}
			}
			paths = next
		}
		for _, p := range paths {
			out[p] = append(out[p], flags...)
		}
	}
	return out
}

// TestUsageTexts: each command and each flag of the usage texts of admin and monitor is in the command tree (the
// usage is the documentation of these commands).
func TestUsageTexts(t *testing.T) {
	root := commands()
	for _, u := range []struct{ cmd, usage string }{{"admin", adminUsage}, {"monitor", monitorUsage}} {
		lines := usageCommands(u.usage)
		if len(lines) < 4 {
			t.Fatalf("%s: only %d usage lines", u.cmd, len(lines))
		}
		for path, flags := range lines {
			c := root.sub(u.cmd)
			for _, w := range strings.Fields(path) {
				if c = c.sub(w); c == nil {
					break
				}
			}
			if c == nil {
				t.Errorf("%s %s: in the usage, but not a command", u.cmd, path)
				continue
			}
			fs := c.describe()
			for _, f := range flags {
				if fs.Lookup(f) == nil {
					t.Errorf("%s %s: the usage has -%s, the command does not", u.cmd, path, f)
				}
			}
		}
	}
}

func TestComplete(t *testing.T) {
	root := completionTree()
	for _, c := range []struct {
		words []string
		want  []string
	}{
		{[]string{"st"}, []string{"status"}},
		{[]string{"server", ""}, []string{"init", "join", "prepare-join", "recover", "rejoin", "revoke-local", "run"}},
		{[]string{"server", "run", "-log-l"}, []string{"-log-level"}},
		{[]string{"server", "run", "-log-level", ""}, []string{"debug", "error", "info", "warn"}},
		{[]string{"server", "init", "-root-key", ""}, []string{":file"}},
		{[]string{"server", "init", "-dir", ""}, []string{":dir"}},
		{[]string{"join", ""}, []string{":file"}},
		{[]string{"join", "-yes", ""}, []string{":file"}},
		{[]string{"nebula", "-config", ""}, []string{":file"}},
		{[]string{"admin", "-yes", "tok"}, []string{"token"}},
		{[]string{"admin", "token", ""}, []string{"create", "show"}},
		{[]string{"admin", "token", "create", "-mode", ""}, []string{"approval", "auto", "auto-restricted", "holding"}},
		{[]string{"admin", "token", "create", "-out", ""}, []string{":file"}},
		{[]string{"admin", "node", "routing", ""}, []string{"off", "on"}},
		{[]string{"admin", "node", "recommendation", "-root-key", "k", ""}, []string{"apply"}},
		{[]string{"admin", "dns", "record", ""}, []string{"add", "list", "remove"}},
		{[]string{"admin", "dns", "record", "add", "-type", ""}, []string{"A", "AAAA", "CNAME"}},
		{[]string{"admin", "dns", "record", "list", "-"}, nil},
		{[]string{"admin", "policy", "set", "-now", ""}, []string{":file"}},
		{[]string{"admin", "unmanaged", "add", "-out", ""}, []string{":dir"}},
		{[]string{"admin", "auth", "step-up-critical", ""}, []string{"any", "webauthn", "webauthn-high"}},
		{[]string{"admin", "device", "revoke", "-"}, []string{"-local"}},
		{[]string{"admin", "device", "revoke", "-local", ""}, nil},
		{[]string{"admin", "route", "list", "-"}, nil},
		{[]string{"admin", "route", "put", "-ro"}, []string{"-routed"}},
		{[]string{"admin", "user", ""}, []string{"create", "disable", "enable", "idle", "idp", "list", "remove", "remove-credentials", "roles"}},
		{[]string{"monitor", "logs", "-"}, []string{"-component", "-follow", "-json", "-level", "-node"}},
		{[]string{"credential", ""}, []string{"password", "recovery", "setup", "totp"}},
		{[]string{"change", "list", "-"}, []string{"-n", "-proposed"}},
		{[]string{"change", "approve", "-"}, []string{"-password-file", "-reason", "-root-detached", "-root-key", "-root-passphrase-file",
			"-root-request-dir"}},
		{[]string{"change", "approve", "-root-key", ""}, []string{":file"}},
		{[]string{"exit", "use", ""}, []string{"default", "off"}},
		{[]string{"settings", "advanced", ""}, []string{"off", "on"}},
		{[]string{"completion", ""}, []string{"bash", "fish", "zsh"}},
		{[]string{"status", "x", ""}, nil},
	} {
		if got := complete(root, c.words); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %q, want %q", c.words, got, c.want)
		}
	}
	got := complete(root, []string{""})
	for _, cmd := range []string{"admin", "server", "up", "completion", "credential", "monitor", "login"} {
		if !contains(got, cmd) {
			t.Errorf("no command %s: %v", cmd, got)
		}
	}
	if contains(got, "__complete") {
		t.Error("the hidden command is in the completion")
	}
}

// TestCompletionCommands: the completion has each command of the usage.
func TestCompletionCommands(t *testing.T) {
	var buf bytes.Buffer
	usage(&buf)
	root := completionTree()
	re := regexp.MustCompile(`(?m)^  ([a-z]+) `)
	var missing []string
	for _, m := range re.FindAllStringSubmatch(buf.String(), -1) {
		if root.subs[m[1]] == nil {
			missing = append(missing, m[1])
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("not in the completion: %v", missing)
	}
}

func TestCompletionScripts(t *testing.T) {
	for _, sh := range []string{"bash", "zsh", "fish"} {
		var out, errb bytes.Buffer
		if code := run([]string{"completion", sh}, &out, &errb); code != 0 || !strings.Contains(out.String(), "__complete") {
			t.Errorf("%s: code %d, %q %q", sh, code, out.String(), errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"__complete", "server", "re"}, &out, &errb); code != 0 || out.String() != "recover\nrejoin\nrevoke-local\n" {
		t.Errorf("__complete: code %d, %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run([]string{"__complete", "-"}, &out, &errb); code != 0 {
		t.Errorf("__complete -: code %d, %q", code, errb.String())
	}
	if code := run([]string{"completion", "tcsh"}, &out, &errb); code != 2 {
		t.Errorf("tcsh: code %d", code)
	}
}

// TestExec: the dispatcher parses the flags of the whole chain before the work (a wrong flag of a subcommand
// needs no agent), and -h ends with 0.
func TestExec(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"admin", "-dir", "/nonexistent", "token", "create", "-nonsense"}, 2, "flag provided but not defined: -nonsense"},
		{[]string{"admin", "token", "create", "-h"}, 0, "-mode"},
		{[]string{"change", "list", "-h"}, 0, "-proposed"},
		{[]string{"nosuch"}, 2, `unknown command "nosuch"`},
		{[]string{"admin", "nosuch", "x"}, 2, `unknown command "nosuch"`},
		{[]string{"exit", "nosuch"}, 2, `unknown command "nosuch"`},
		{[]string{"-h"}, 0, "Usage: magrathea <command>"},
		{[]string{}, 2, "Usage: magrathea <command>"},
	} {
		var out, errb bytes.Buffer
		code := run(c.args, &out, &errb)
		if code != c.code || !strings.Contains(out.String()+errb.String(), c.out) {
			t.Errorf("%q: code %d, output %q %q", c.args, code, out.String(), errb.String())
		}
	}
}

// TestLeafWithSubcommand: a command with its own work and a subcommand (admin backup and admin backup recipients):
// the word of the subcommand runs the subcommand, not the work of the command.
func TestLeafWithSubcommand(t *testing.T) {
	var ran []string
	parent := clientLeaf("backup", "test", "usage\n", nil, func(fs *flag.FlagSet, _ *clientCtx, _ cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			ran = append(ran, "backup")
			return nil
		}
	})
	parent.subs = append(parent.subs, clientLeaf("recipients", "test", "usage\n", nil,
		func(fs *flag.FlagSet, _ *clientCtx, _ cmdIO) func() error {
			return func() error { ran = append(ran, "recipients "+strings.Join(fs.Args(), " ")); return nil }
		}))
	root := &command{name: "x", subs: []*command{parent}}
	var out, errb bytes.Buffer
	x := cmdIO{stdout: &out, stderr: &errb}
	if code := root.exec("x", []string{"backup", "recipients", "age1a", "age1b"}, x); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if code := root.exec("x", []string{"backup"}, x); code != 0 {
		t.Fatalf("code %d: %s", code, errb.String())
	}
	if code := root.exec("x", []string{"backup", "other"}, x); code != 2 {
		t.Errorf("an unknown word: code %d", code)
	}
	if got := strings.Join(ran, ", "); got != "recipients age1a age1b, backup" {
		t.Errorf("ran %q", got)
	}
}
