package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

// jsonEnvelope is the shape of the output of -json (version 1).
type jsonEnvelope struct {
	Version  int                        `json:"version"`
	Command  string                     `json:"command"`
	ExitCode int                        `json:"exit_code"`
	Result   map[string]json.RawMessage `json:"result"`
	Output   []string                   `json:"output"`
}

func decodeEnvelope(t *testing.T, out string) jsonEnvelope {
	t.Helper()
	var e jsonEnvelope
	if err := json.Unmarshal([]byte(out), &e); err != nil || strings.Count(strings.TrimSpace(out), "\n") != 0 {
		t.Fatalf("not one JSON object: %v\n%s", err, out)
	}
	return e
}

// TestJSONEachCommand (plan 67 B22, question 587): each command with a function accepts -json (also after its
// arguments), except the commands of noJSON; each of them is a command and has a reason.
func TestJSONEachCommand(t *testing.T) {
	root := commands()
	var walk func(c *command, words []string)
	n := 0
	walk = func(c *command, words []string) {
		for _, s := range c.subs {
			walk(s, append(append([]string{}, words...), s.name))
		}
		path := strings.Join(words, " ")
		if c.hidden || c.setup == nil || len(words) == 0 {
			return
		}
		fs := flag.NewFlagSet(path, flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		c.setup(fs, cmdIO{stdin: strings.NewReader(""), stdout: io.Discard, stderr: io.Discard})
		if _, ok := noJSON[path]; ok {
			if path != "monitor logs" && fs.Lookup("json") != nil {
				t.Errorf("%s: in noJSON, but it has its own -json", path)
			}
			return
		}
		n++
		var out, errb bytes.Buffer
		code := run(append(append([]string{}, words...), "-json", "-h"), &out, &errb)
		if code != 0 || strings.Contains(errb.String(), "not defined") {
			t.Errorf("%s -json -h: exit code %d, %s", path, code, errb.String())
			return
		}
		// A command with a function and subcommands (admin backup) reads the flags after a subcommand word too.
		if e := decodeEnvelope(t, out.String()); e.Version != 1 || !strings.HasPrefix(path, e.Command) || len(e.Output) == 0 {
			t.Errorf("%s -json -h: %+v", path, e)
		}
	}
	walk(root, nil)
	if min := map[bool]int{true: 15, false: 150}[variantText != ""]; n < min { // the minimal build has fewer commands
		t.Errorf("only %d commands with -json", n)
	}
	for path, reason := range noJSON {
		c := root
		for _, w := range strings.Fields(path) {
			if c = c.sub(w); c == nil {
				break
			}
		}
		if (c == nil && variantText == "") || len(reason) < 5 {
			t.Errorf("noJSON %q: not a command, or no reason", path)
		}
	}
}

// TestJSONEnvelope: the shape of version 1; without -json the output is the text; a failure gives its exit code in
// the object, and the text of the error stays on stderr. No test uses the agent of the host.
func TestJSONEnvelope(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version", "-json"}, &out, &errb); code != 0 {
		t.Fatalf("version -json: %d %s", code, errb.String())
	}
	e := decodeEnvelope(t, out.String())
	if e.Version != jsonVersion || e.Command != "version" || e.ExitCode != 0 || len(e.Output) != 1 ||
		!strings.HasPrefix(e.Output[0], "magrathea ") || e.Result != nil || !strings.Contains(errb.String(), "magrathea ") {
		t.Errorf("version -json: %+v (stderr %q)", e, errb.String())
	}
	out.Reset()
	run([]string{"version"}, &out, &errb)
	if !strings.HasPrefix(out.String(), "magrathea ") {
		t.Errorf("version: %q", out.String())
	}
	out.Reset()
	errb.Reset()
	code := run([]string{"status", "-dir", t.TempDir(), "-json"}, &out, &errb)
	if e := decodeEnvelope(t, out.String()); code == 0 || e.ExitCode != code || errb.Len() == 0 {
		t.Errorf("status of a missing directory -json: %d %+v %q", code, e, errb.String())
	}
}

// TestJSONAfterWords: -json also after the words that a command reads itself (settings reset), and after "--" it is a
// word. The socket does not exist: the command fails with an envelope, not with a wrong use (2).
func TestJSONAfterWords(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "none.sock")
	var out, errb bytes.Buffer
	code := run([]string{"settings", "-socket", sock, "reset", "-json"}, &out, &errb)
	if e := decodeEnvelope(t, out.String()); code == 0 || code == codeUsage || e.ExitCode != code || e.Command != "settings" {
		t.Errorf("settings reset -json: %d %+v %q", code, e, errb.String())
	}
	if got := takeJSON([]string{"a", "-json", "--", "-json"}, new(bool)); strings.Join(got, " ") != "a -- -json" {
		t.Errorf("takeJSON: %q", got)
	}
}

func TestWantsJSON(t *testing.T) {
	for args, want := range map[string]bool{"-json": true, "--json": true, "-json=true": true, "a -json": true,
		"-- -json": false, "-jsonx": false, "json": false} {
		if got := wantsJSON(strings.Fields(args)); got != want {
			t.Errorf("%q: %v", args, got)
		}
	}
}
