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
	"time"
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
		{[]string{"admin", "dns", "record", "list", "-"}, []string{"-json"}},
		{[]string{"admin", "policy", "set", "-now", ""}, []string{":file"}},
		{[]string{"admin", "unmanaged", "create", "-out", ""}, []string{":dir"}},
		{[]string{"admin", "auth", "step-up-critical", ""}, []string{"any", "webauthn", "webauthn-high"}},
		{[]string{"admin", "device", "revoke", "-"}, []string{"-json", "-local"}},
		{[]string{"admin", "device", "revoke", "-local", ""}, nil},
		{[]string{"admin", "route", "list", "-"}, []string{"-json"}},
		{[]string{"admin", "route", "put", "-ro"}, []string{"-routed"}},
		{[]string{"admin", "user", ""}, []string{"create", "device-limit", "disable", "enable", "idle", "idp", "list", "remove", "remove-credentials", "roles"}},
		{[]string{"monitor", "logs", "-"}, []string{"-component", "-follow", "-json", "-level", "-node"}},
		{[]string{"credential", ""}, []string{"password", "recovery", "setup", "totp"}},
		{[]string{"change", "list", "-"}, []string{"-json", "-n", "-proposed"}},
		{[]string{"change", "approve", "-"}, []string{"-json", "-password-file", "-reason", "-root-detached", "-root-key", "-root-passphrase-file",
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

// TestHelp: -h of each kind of command prints its usage and its flags on stdout with the exit code 0; help <command>
// is the same; the usage of a command below the second word has only its lines.
func TestHelp(t *testing.T) {
	for _, c := range []struct {
		args          []string
		want, notWant []string
	}{
		{[]string{"admin", "-h"}, []string{"token create", "user remove <login>", "-yes"}, nil},
		{[]string{"server", "-h"}, []string{"usage: magrathea server init|"}, nil},
		{[]string{"admin", "user", "remove", "-h"}, []string{"user remove <login>", "All commands: magrathea admin -h"},
			[]string{"token create", "user create"}},
		{[]string{"help", "admin", "user", "remove"}, []string{"user remove <login>"}, []string{"token create"}},
		{[]string{"help", "admin"}, []string{"token create", "-yes"}, nil},
		{[]string{"help", "exit", "use"}, []string{"use <name>", "-socket"}, nil},
		{[]string{"root", "sign", "-h"}, []string{"sign [-root-key <file>]", "-root-passphrase-file"}, []string{"pub -root-key"}},
		{[]string{"change", "rollback", "-h"}, []string{"rollback <revision>"}, nil},
		{[]string{"monitor", "logs", "-h"}, []string{"logs [-node <name>]", "-follow"}, []string{"top [-once]"}},
		{[]string{"status", "-h"}, []string{"usage: magrathea status", "-peers"}, nil},
		{[]string{"-version"}, []string{"magrathea " + Version}, nil},
		{[]string{"--version"}, []string{"magrathea " + Version}, nil},
	} {
		var out, errb bytes.Buffer
		code := run(c.args, &out, &errb)
		if code != 0 || errb.Len() != 0 {
			t.Errorf("%q: code %d, stderr %q", c.args, code, errb.String())
		}
		for _, w := range c.want {
			if !strings.Contains(out.String(), w) {
				t.Errorf("%q: no %q in %q", c.args, w, out.String())
			}
		}
		for _, w := range c.notWant {
			if strings.Contains(out.String(), w) {
				t.Errorf("%q: %q in %q", c.args, w, out.String())
			}
		}
	}
}

// TestHelpWords: -h after the words of a command that reads its words itself prints the help and does nothing
// (no agent: the socket does not exist); another word with "-" after exit use is a usage error.
func TestHelpWords(t *testing.T) {
	sock := []string{"-socket", "/nonexistent/agent.sock"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"exit", "use", "-h"}, "use <name>"},
		{[]string{"tunnel", "close", "-h"}, "tunnel close"},
		{[]string{"tunnel", "close", "laptop", "--help"}, "tunnel close"},
		{[]string{"settings", "set", "-h"}, "settings set <key> <value>"},
		{[]string{"debug", "on", "-h"}, "turn on a debug session"},
		{[]string{"consent", "accept", "-h"}, "accept <document>"},
	} {
		var out, errb bytes.Buffer
		args := append(append([]string{c.args[0]}, sock...), c.args[1:]...)
		if code := run(args, &out, &errb); code != 0 || !strings.Contains(out.String(), c.want) || errb.Len() != 0 {
			t.Errorf("%q: code %d, stdout %q, stderr %q", c.args, code, out.String(), errb.String())
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"exit", "-socket", "/nonexistent/agent.sock", "use", "-x"}, &out, &errb); code != 2 {
		t.Errorf("exit use -x: code %d, %q", code, errb.String())
	}
}

// TestUsageErrors: a command without its arguments prints only its lines of the usage; an unknown command gets a
// suggestion for a close name.
func TestUsageErrors(t *testing.T) {
	for _, c := range []struct {
		args          []string
		want, notWant []string
	}{
		{[]string{"admin", "user"}, []string{"user remove <login>", "All commands: magrathea admin -h"}, []string{"token create"}},
		// The usage needs no agent (the Nix build has no socket; the owner, 2026-12-10).
		{[]string{"admin", "-socket", "/nonexistent/agent.sock", "user"}, []string{"user remove <login>"}, nil},
		{[]string{"admin", "-socket", "/nonexistent/agent.sock", "uesr"}, []string{`Did you mean "user"?`}, nil},
		{[]string{"statsu"}, []string{`unknown command "statsu"`, `Did you mean "status"?`, "All commands: magrathea -h"},
			[]string{"Commands:"}},
		{[]string{"admin", "uesr"}, []string{`Did you mean "user"?`}, []string{"token create"}},
		{[]string{"completion", "tsch"}, []string{"usage: magrathea completion bash|zsh|fish"}, nil},
	} {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code != 2 {
			t.Errorf("%q: code %d", c.args, code)
		}
		for _, w := range c.want {
			if !strings.Contains(errb.String(), w) {
				t.Errorf("%q: no %q in %q", c.args, w, errb.String())
			}
		}
		for _, w := range c.notWant {
			if strings.Contains(errb.String(), w) {
				t.Errorf("%q: %q in %q", c.args, w, errb.String())
			}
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

// TestInterspersedFlags: the flags of an admin command can follow its arguments (admin consent show <doc>
// -missing); a word that is not a flag of the command, "-" and the words after "--" stay arguments.
func TestInterspersedFlags(t *testing.T) {
	var got []string
	var missing bool
	var version int
	l := clientLeaf("show", "test", "usage\n", nil, func(fs *flag.FlagSet, _ *clientCtx, _ cmdIO) func() error {
		fs.BoolVar(&missing, "missing", false, "")
		fs.IntVar(&version, "version", 0, "")
		return func() error { got = fs.Args(); return nil }
	})
	root := &command{name: "x", subs: []*command{l}}
	for _, c := range []struct {
		args    []string
		want    []string
		missing bool
		version int
	}{
		{[]string{"show", "terms", "-missing"}, []string{"terms"}, true, 0},
		{[]string{"show", "-missing", "terms"}, []string{"terms"}, true, 0},
		{[]string{"show", "terms", "-version", "3", "-missing"}, []string{"terms"}, true, 3},
		{[]string{"show", "a", "-1", "b"}, []string{"a", "-1", "b"}, false, 0},
		{[]string{"show", "-", "-missing"}, []string{"-"}, true, 0},
		{[]string{"show", "a", "--", "-missing"}, []string{"a", "-missing"}, false, 0},
	} {
		got, missing, version = nil, false, 0
		var out, errb bytes.Buffer
		if code := root.exec("x", c.args, cmdIO{stdout: &out, stderr: &errb}); code != 0 {
			t.Errorf("%q: code %d %s", c.args, code, errb.String())
			continue
		}
		if !reflect.DeepEqual(got, c.want) || missing != c.missing || version != c.version {
			t.Errorf("%q: args %q missing %v version %d", c.args, got, missing, version)
		}
	}
}

// TestDurationFlag: the duration flags of the admin commands accept days and Go durations, and print their
// defaults short.
func TestDurationFlag(t *testing.T) {
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.SetOutput(&bytes.Buffer{})
	d := durationFlag(fs, "valid", 24*time.Hour, "validity of the token")
	for in, want := range map[string]time.Duration{"7d": 7 * 24 * time.Hour, "36h": 36 * time.Hour, "90m": 90 * time.Minute} {
		if err := fs.Parse([]string{"-valid", in}); err != nil || *d != want {
			t.Errorf("-valid %s: %v %v", in, *d, err)
		}
	}
	if err := fs.Parse([]string{"-valid", "x"}); err == nil {
		t.Error("-valid x: no error")
	}
	for d, want := range map[time.Duration]string{24 * time.Hour: "24h", 365 * 24 * time.Hour: "365d",
		90 * time.Minute: "1h30m", 2 * time.Second: "2s", 4 * time.Hour: "4h", 0: "0s"} {
		if got := shortDuration(d); got != want {
			t.Errorf("shortDuration(%v) = %q, want %q", d, got, want)
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"admin", "token", "create", "-h"}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "-valid duration") || !strings.Contains(out.String(), "(default 24h)") {
		t.Errorf("admin token create -h: %d %q", code, out.String())
	}
}

// TestHiddenFlags: a command of a shared flag set shows only its own flags in the help and the completion, and still
// accepts the others (scripts).
func TestHiddenFlags(t *testing.T) {
	for _, c := range []struct {
		args          []string
		want, notWant []string
	}{
		{[]string{"whoami", "-h"}, []string{"-dir", "-socket"}, []string{"-password-file", "-idp", "-webauthn"}},
		{[]string{"logout", "-h"}, []string{"-socket"}, []string{"-totp-secret-out"}},
		{[]string{"login", "-h"}, []string{"-password-file", "-idp"}, []string{"-totp-secret-out"}},
		{[]string{"credential", "password", "-h"}, []string{"-totp-secret-out"}, []string{"-webauthn"}},
		{[]string{"admin", "device", "suspend", "-h"}, nil, []string{"-code"}},
		{[]string{"admin", "device", "approve", "-h"}, []string{"-code"}, nil},
		{[]string{"admin", "setting", "list", "-h"}, []string{"-device"}, []string{"-rule", "-priority"}},
		{[]string{"admin", "unmanaged", "gate", "-h"}, nil, []string{"-pubkey", "-make-key"}},
		{[]string{"admin", "unmanaged", "issue", "-h"}, []string{"-key"}, []string{"-pubkey", "-lifetime"}},
	} {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code != 0 {
			t.Errorf("%q: code %d %s", c.args, code, errb.String())
		}
		for _, w := range c.want {
			if !strings.Contains(out.String(), "  "+w+" ") && !strings.Contains(out.String(), "  "+w+"\n") {
				t.Errorf("%q: no %s in %q", c.args, w, out.String())
			}
		}
		for _, w := range c.notWant {
			if strings.Contains(out.String(), "  "+w+" ") || strings.Contains(out.String(), "  "+w+"\n") {
				t.Errorf("%q: %s in %q", c.args, w, out.String())
			}
		}
	}
	if got := complete(completionTree(), []string{"whoami", "-"}); !reflect.DeepEqual(got, []string{"-dir", "-json", "-socket"}) {
		t.Errorf("whoami -: %q", got)
	}
	// A hidden flag still parses: the work runs (and fails without an agent), not the usage.
	var out, errb bytes.Buffer
	if code := run([]string{"whoami", "-dir", t.TempDir(), "-socket", "/nonexistent/agent.sock", "-webauthn"}, &out, &errb); code != 1 {
		t.Errorf("whoami -webauthn: code %d %s", code, errb.String())
	}
}

// historyRef matches a reference that the reader cannot use in a help text: a release, an ADR, a plan, a question,
// a finding or a phase.
var historyRef = regexp.MustCompile(`release 0\.|ADR-[0-9]|plans?[ /§]*[0-9]|question [0-9]|\b[SPMHF]-[0-9]|Phase [0-9]|§`)

// TestHelpNoReferences: the help of each command has no references to the history of the project.
func TestHelpNoReferences(t *testing.T) {
	var paths []cmdPath
	walkCommands(commands(), nil, &paths)
	for _, p := range paths {
		// tray: its texts belong to the tray (TestTray*).
		if p.c.hidden || !p.c.runs() || len(p.words) > 0 && p.words[0] == "tray" {
			continue
		}
		var out, errb bytes.Buffer
		run(append(append([]string{}, p.words...), "-h"), &out, &errb)
		for _, l := range strings.Split(out.String(), "\n") {
			if historyRef.MatchString(l) {
				t.Errorf("%s -h: %q", strings.Join(p.words, " "), strings.TrimSpace(l))
			}
		}
	}
}

// valueList is a list of fixed values in the help of a flag: the whole text, or the text after a colon, up to its end,
// a semicolon or a parenthesis: "a, b or c", "a or b", "a, b, c".
var valueList = regexp.MustCompile(`(?:^|: )([a-z0-9-]+(?:(?:, [a-z0-9-]+)+(?:,? or [a-z0-9-]+)?| or [a-z0-9-]+))(?:$|;| \()`)

// TestCompletionValues (plan 67 B22, CLI-10): each flag whose help lists its fixed values completes them, and the
// commands that read their own words complete them.
func TestCompletionValues(t *testing.T) {
	notValues := map[string]bool{ // a list in the help that is not the values of the flag
		"admin service offer -zone": true, // names or patterns
		"config propose -wait":      true, // the end states of the wait; the value is a duration
	}
	var paths []cmdPath
	walkCommands(commands(), nil, &paths)
	for _, p := range paths {
		if p.c.hidden || p.c.setup == nil || p.c.raw {
			continue
		}
		name := strings.Join(p.words, " ")
		visibleFlags(p.c.describe()).VisitAll(func(f *flag.Flag) {
			m := valueList.FindStringSubmatch(f.Usage)
			if m == nil || isBool(f) || notValues[name+" -"+f.Name] {
				return
			}
			for _, v := range regexp.MustCompile(`,? or |, `).Split(m[1], -1) {
				if !contains(p.c.values[f.Name], v) {
					t.Errorf("%s -%s: the help lists %q, the completion does not have it (%q)", name, f.Name, v, m[1])
				}
			}
		})
	}
	root := completionTree()
	for _, c := range []struct {
		words []string
		has   string
	}{
		{[]string{"admin", "device", "list", "-state", ""}, "quarantined"},
		{[]string{"admin", "user", "create", "-roles", ""}, "debugger"},
		{[]string{"consent", ""}, "save"},
		{[]string{"consent", "-no-pager", ""}, "backup-key"},
		{[]string{"settings", "set", ""}, "dns.mode"},
		{[]string{"admin", "setting", "set", "-device", "d", ""}, "dns.mode"},
		{[]string{"admin", "exit", "offer", "-mode", ""}, "required"},
		{[]string{"admin", "approval", "set", "-step-up", ""}, "passkey"},
		{[]string{"nebula", "-firewall", ""}, "protect"},
	} {
		if got := complete(root, c.words); !contains(got, c.has) {
			t.Errorf("%q: %q, want %q in it", c.words, got, c.has)
		}
	}
}

// TestAddValuesOnlyKnownFlags: addValues adds the values of a flag only when the command of this build has the flag
// (the command service of Windows has no -firewall; the Windows level A test found it).
func TestAddValuesOnlyKnownFlags(t *testing.T) {
	root := &command{name: "magrathea", subs: []*command{leaf("service", func(fs *flag.FlagSet, _ cmdIO) func() int {
		fs.String("config", "", "")
		return nil
	})}}
	addValues(root)
	if v := root.sub("service").values; v["firewall"] != nil {
		t.Errorf("values for -firewall of a service without the flag: %v", v)
	}
}
