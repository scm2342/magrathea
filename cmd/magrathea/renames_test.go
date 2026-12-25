//go:build !magrathea_agent

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// Plan 67 B24, question 578: the old form of a renamed command gives an error with the new form (exit code 2, no
// agent), and the new form is a command. The socket does not exist: no test uses the agent of the host.
func TestRenamedCommands(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"admin", "approvals", "show"}, "magrathea admin approval show"},
		{[]string{"admin", "-yes", "approvals", "set", "high", "-approvers", "2"}, "magrathea admin approval set high -approvers 2"},
		{[]string{"admin", "features", "list"}, "magrathea admin feature list"},
		{[]string{"admin", "features", "settings", "-quota", "90"}, "magrathea admin feature setting -quota 90"},
		{[]string{"admin", "reports", "show", "-days", "7"}, "magrathea admin report show -days 7"},
		{[]string{"admin", "device", "settings", "-restricted", "7d"}, "magrathea admin device setting -restricted 7d"},
		{[]string{"admin", "node", "settings", "-target", "5"}, "magrathea admin node setting -target 5"},
		{[]string{"admin", "webhook", "set", "-url", "https://x"}, "magrathea admin webhook put -url https://x"},
		{[]string{"admin", "backup", "target", "set", "s3"}, "magrathea admin backup target put s3"},
		{[]string{"admin", "unmanaged", "add", "-name", "cam"}, "magrathea admin unmanaged create -name cam"},
		{[]string{"wireguard", "add", "-name", "phone"}, "magrathea wireguard create -name phone"},
	} {
		var out, errb bytes.Buffer
		code := run(append([]string{c.args[0], "-socket", sock}, c.args[1:]...), &out, &errb)
		if code != 2 || !strings.Contains(errb.String(), "new name: "+c.want+"\n") {
			t.Errorf("%v: exit code %d, %q", c.args, code, errb.String())
		}
	}
	root := commands()
	for old, n := range renames {
		cmd := root
		for _, w := range strings.Fields(n) {
			if cmd = cmd.sub(w); cmd == nil || cmd.renamed {
				t.Fatalf("%s: the new form %s is not a command", old, n)
			}
		}
	}
}

// Question 578: -yes is accepted before and after the subcommand: with -h at the end, the parse ends with the help
// (exit code 0) and nothing runs; a flag that the command does not have is an error (exit code 2).
func TestYesBeforeAndAfter(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock") // no test uses the agent of the host
	for _, args := range [][]string{
		{"admin", "-yes", "user", "remove", "alice", "-h"},
		{"admin", "user", "remove", "-yes", "alice", "-h"},
		{"admin", "user", "remove", "alice", "-yes", "-h"},
		{"change", "-yes", "approve", "chg_1", "-h"},
		{"change", "approve", "-yes", "chg_1", "-h"},
		{"change", "rollback", "7", "-yes", "-h"},
		{"config", "-yes", "manage", "dns", "-h"},
		{"config", "manage", "-yes", "dns", "-h"},
		{"settings", "-yes", "advanced", "on", "-h"},
		{"settings", "advanced", "on", "-yes", "-h"},
		{"consent", "-yes", "backup-key", "attest", "-h"},
	} {
		var out, errb bytes.Buffer
		if code := run(append([]string{args[0], "-socket", sock}, args[1:]...), &out, &errb); code != 0 || strings.Contains(errb.String(), "flag provided but not defined") {
			t.Errorf("%v: exit code %d, %q", args, code, errb.String())
		}
	}
}

// Plan 67 B22, CLI-09: consent save has -out and -attachment as the other commands; the old names -o and -n give an
// error with the new name (exit code 2) and are not in the help.
func TestRenamedFlags(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock") // no test uses the agent of the host
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"consent", "-socket", sock, "save", "doc", "-o", "ca.crt"}, "the flag has a new name: -out"},
		{[]string{"consent", "-socket", sock, "-n", "2", "save", "doc"}, "the flag has a new name: -attachment"},
	} {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code != 2 || !strings.Contains(errb.String(), c.want) {
			t.Errorf("%v: exit code %d, %q", c.args, code, errb.String())
		}
	}
	var out, errb bytes.Buffer
	run([]string{"consent", "-h"}, &out, &errb)
	if h := out.String(); !strings.Contains(h, "-out file") || !strings.Contains(h, "-attachment") ||
		strings.Contains(h, "\n  -o ") || strings.Contains(h, "\n  -n ") {
		t.Errorf("consent -h:\n%s", h)
	}
}

// CLI-09: each usage text writes the socket flag the same way.
func TestSocketUsageWords(t *testing.T) {
	var walk func(c *command, path string)
	walk = func(c *command, path string) {
		for _, l := range strings.Split(c.usage, "\n") {
			if i := strings.Index(l, "-socket <"); i >= 0 && !strings.HasPrefix(l[i:], "-socket <agent socket>") &&
				!strings.HasPrefix(l[i:], "-socket <signer socket>") {
				t.Errorf("%s: %q", path, l)
			}
		}
		for _, s := range c.subs {
			walk(s, path+" "+s.name)
		}
	}
	walk(commands(), "magrathea")
}
