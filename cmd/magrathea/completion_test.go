package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/scm2342/magrathea/internal/admin"
)

// helpFlags parses the flags of the output of a flag.FlagSet (-h): name → the flag has a value.
func helpFlags(out string) map[string]bool {
	re := regexp.MustCompile(`(?m)^  -([a-zA-Z0-9-]+)(?: (\S+))?(?:\t|$)`)
	flags := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(out, -1) {
		flags[m[1]] = m[2] != ""
	}
	return flags
}

func treeFlags(n *compNode) map[string]bool {
	flags := map[string]bool{}
	for name, f := range n.flags {
		flags[name] = f.value
	}
	return flags
}

// captureHelp runs f and returns its output and the output on os.Stderr (magrathea nebula writes there).
func captureHelp(t *testing.T, f func(stdout, stderr io.Writer)) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	var buf, piped bytes.Buffer
	done := make(chan struct{})
	go func() { _, _ = io.Copy(&piped, r); close(done) }()
	func() {
		defer func() { _ = recover() }() // a command that uses its client before the flags (nil here)
		f(&buf, &buf)
	}()
	os.Stderr = saved
	_ = w.Close()
	<-done
	return buf.String() + piped.String()
}

type compPath struct {
	words []string
	node  *compNode
}

func walk(n *compNode, words []string, out *[]compPath) {
	*out = append(*out, compPath{append([]string{}, words...), n})
	for name, c := range n.subs {
		walk(c, append(words, name), out)
	}
}

// TestCompletionFlags: the completion has each flag of each command, and only these, with its kind (a value or a
// bool), compared with the output of -h.
func TestCompletionFlags(t *testing.T) {
	root := completionTree()
	var paths []compPath
	walk(root, nil, &paths)
	monitorCmds := map[string]func(context.Context, *admin.Client, []string, io.Writer, io.Writer) error{
		"logs": monitorLogs, "traces": monitorTraces, "top": monitorTop, "serve": monitorServe,
	}
	checked := 0
	for _, p := range paths {
		if len(p.words) == 0 {
			continue
		}
		var out string
		switch {
		case p.words[0] == "admin" && len(p.words) >= 3:
			args := append(append([]string{}, p.words[3:]...), "-h")
			out = captureHelp(t, func(stdout, stderr io.Writer) {
				_ = adminCommand(context.Background(), nil, p.words[1], p.words[2], args, stdout, stderr)
			})
		case p.words[0] == "monitor" && len(p.words) == 2:
			out = captureHelp(t, func(stdout, stderr io.Writer) {
				_ = monitorCmds[p.words[1]](context.Background(), nil, []string{"-h"}, stdout, stderr)
			})
		case p.words[0] == "monitor" || p.words[0] == "admin" && len(p.words) == 2:
			continue // monitor: a usage of its own; admin <noun>: no command
		case p.words[0] == "completion" || p.words[0] == "help" || p.words[0] == "version":
			continue
		default:
			// The flags of a command are before its subcommand: credential -h, not credential setup -h.
			words := p.words
			if len(p.node.subs) == 0 && len(p.node.flags) == 0 && len(words) > 1 {
				continue
			}
			out = captureHelp(t, func(stdout, stderr io.Writer) {
				run(append(append([]string{}, words...), "-h"), stdout, stderr)
			})
		}
		// Each flag of the completion is a flag of the command, with the same kind. Some commands share a flag
		// set (unmanaged, setting), and some use the client before they parse the flags (no -h output here).
		got, want := treeFlags(p.node), helpFlags(out)
		if len(want) == 0 || strings.Join(p.words, " ") == "change list" { // list -proposed is an argument
			continue
		}
		for name, value := range got {
			if v, ok := want[name]; !ok || v != value {
				t.Errorf("%s: flag -%s (value %v) is not in -h: %v", strings.Join(p.words, " "), name, value, want)
			}
		}
		if len(got) == 0 && strings.Join(p.words, " ") != "admin unmanaged gate" { // gate: the flag set of unmanaged
			t.Errorf("%s: no flags in the completion, -h %v", strings.Join(p.words, " "), want)
		}
		checked++
	}
	if checked < 40 {
		t.Errorf("only %d commands checked", checked)
	}
}

func TestComplete(t *testing.T) {
	root := completionTree()
	for _, c := range []struct {
		words []string
		want  []string
	}{
		{[]string{""}, nil}, // all commands: checked below
		{[]string{"st"}, []string{"status"}},
		{[]string{"server", ""}, []string{"init", "join", "prepare-join", "recover", "rejoin", "revoke-local", "run"}},
		{[]string{"server", "run", "-log-l"}, []string{"-log-level"}},
		{[]string{"server", "run", "-log-level", ""}, []string{"debug", "error", "info", "warn"}},
		{[]string{"server", "init", "-root-key", ""}, []string{":file"}},
		{[]string{"server", "init", "-dir", ""}, []string{":dir"}},
		{[]string{"join", ""}, []string{":file"}},
		{[]string{"join", "-yes", ""}, []string{":file"}},
		{[]string{"admin", "-yes", "tok"}, []string{"token"}},
		{[]string{"admin", "token", ""}, []string{"create", "show"}},
		{[]string{"admin", "token", "create", "-mode", ""}, []string{"approval", "auto", "holding"}},
		{[]string{"admin", "token", "create", "-out", ""}, []string{":file"}},
		{[]string{"admin", "node", "routing", ""}, []string{"off", "on"}},
		{[]string{"admin", "dns", "record", ""}, []string{"add", "list", "remove"}},
		{[]string{"admin", "dns", "record", "add", "-type", ""}, []string{"A", "AAAA", "CNAME"}},
		{[]string{"admin", "policy", "set", "-now", ""}, []string{":file"}},
		{[]string{"admin", "unmanaged", "add", "-out", ""}, []string{":dir"}},
		{[]string{"admin", "auth", "step-up-critical", ""}, []string{"any", "webauthn", "webauthn-high"}},
		{[]string{"admin", "device", "revoke", "-local", ""}, nil},
		{[]string{"admin", "user", ""}, []string{"create", "disable", "enable", "list", "roles"}},
		{[]string{"monitor", "logs", "-"}, []string{"-component", "-follow", "-json", "-level", "-node"}},
		{[]string{"credential", ""}, []string{"password", "recovery", "setup", "totp"}},
		{[]string{"change", "list", "-"}, []string{"-proposed"}},
		// The flags of approve and reject: after the client, thus not in TestCompletionFlags.
		{[]string{"change", "approve", "-"}, []string{"-password-file", "-root-key", "-root-passphrase-file"}},
		{[]string{"change", "approve", "-root-key", ""}, []string{":file"}},
		{[]string{"completion", ""}, []string{"bash", "fish", "zsh"}},
		{[]string{"status", "x", ""}, nil},
	} {
		got := complete(root, c.words)
		if c.want == nil && c.words[0] == "" {
			for _, cmd := range []string{"admin", "server", "up", "completion", "credential", "monitor"} {
				if !contains(got, cmd) {
					t.Errorf("no command %s: %v", cmd, got)
				}
			}
			if contains(got, "__complete") {
				t.Error("the hidden command is in the completion")
			}
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q: %q, want %q", c.words, got, c.want)
		}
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
	for _, cmd := range []string{"login", "logout", "whoami"} {
		if root.subs[cmd] == nil {
			missing = append(missing, cmd)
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
		t.Errorf("__complete: code %d, %q", code, out.String())
	}
	if code := run([]string{"completion", "tcsh"}, &out, &errb); code != 2 {
		t.Errorf("tcsh: code %d", code)
	}
}
