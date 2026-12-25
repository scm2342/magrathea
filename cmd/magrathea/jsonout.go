package main

// The output of -json (plan 67 B22, question 587). Each command that is not a daemon or an interactive program accepts
// -json (one registration in exec, registerJSON). With -json, the standard output has only one JSON object at the end:
//
//	{"version": 1, "command": "admin device list", "exit_code": 0, "result": {...}, "output": ["...", ...]}
//
// version is the version of this shape (jsonVersion); command the words of the command; exit_code the exit code of
// the process; result the data of the command (absent when the command has none); output the lines that the command
// wrote for a person. The lines also go to stderr at once (a link to open, a review, a question). A new field in
// result does not change the version; a removed or changed field does.

import (
	"bytes"
	"encoding/json"
	"flag"
	"io"
	"os"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

// jsonVersion is the version of the shape of the JSON output.
const jsonVersion = 1

// jsonHelp is the help of the flag -json.
const jsonHelp = "print one JSON object on stdout: version, command, exit_code, result, output (the text lines; " +
	"they also go to stderr)"

// noJSON are the commands without -json, with the reason: daemons, interactive programs, streams, and the commands
// of the completion and the help. doc/frontends.md names them (TestJSONEachCommand).
var noJSON = map[string]string{
	"nebula":             "a daemon",
	"agent":              "a daemon",
	"service":            "a daemon",
	"hooks":              "a daemon",
	"wgbridge supervise": "a daemon",
	"wgbridge run":       "a daemon",
	"services supervise": "a daemon",
	"services run":       "a daemon",
	"server run":         "a daemon",
	"signer":             "a daemon",
	"edge":               "a daemon",
	"k8s proxy":          "a daemon",
	"k8s operator":       "a daemon",
	"nm-plugin":          "a daemon",
	"monitor serve":      "a daemon",
	"tui":                "an interactive program",
	"gui":                "an interactive program",
	"tray":               "an interactive program",
	"mcp":                "an interactive program (JSON-RPC on stdin and stdout)",
	"monitor top":        "a live view",
	"monitor traces":     "a stream",
	"monitor logs":       "a stream; its own -json prints one JSON object for each line",
	"help":               "the help",
	"__complete":         "the completion",
}

// markNoJSON marks the commands of noJSON below root.
func markNoJSON(root *command) {
	for path := range noJSON {
		c := root
		for _, w := range strings.Fields(path) {
			if c = c.sub(w); c == nil {
				break
			}
		}
		if c != nil {
			c.noJSON = true
		}
	}
}

// jsonOut is the standard output of a command with -json in its arguments (wantsJSON): it keeps the lines and the
// result until the end (finish). Without the flag -json of the parse (a value "-json" of another flag), the lines go
// to the standard output at once.
type jsonOut struct {
	out, tee io.Writer // the standard output and the standard error of the process
	buf      bytes.Buffer
	on       bool // the flag -json
	direct   bool // no -json after the parse: write to out
	command  string
	result   map[string]any
}

func (j *jsonOut) Write(p []byte) (int, error) {
	if j.direct {
		return j.out.Write(p)
	}
	if j.on && j.tee != nil {
		_, _ = j.tee.Write(p)
	}
	return j.buf.Write(p)
}

// parsed ends the parse: without -json, the lines go to the standard output from now on.
func (j *jsonOut) parsed() {
	if !j.on && !j.direct {
		_, _ = j.out.Write(j.buf.Bytes())
		j.buf.Reset()
		j.direct = true
	}
}

// finish writes the JSON object (with -json) or the rest of the lines, and returns the exit code.
func (j *jsonOut) finish(code int) int {
	if !j.on {
		j.parsed()
		return code
	}
	lines := []string{}
	if s := strings.TrimSuffix(j.buf.String(), "\n"); s != "" {
		lines = strings.Split(s, "\n")
	}
	v := struct {
		Version  int            `json:"version"`
		Command  string         `json:"command"`
		ExitCode int            `json:"exit_code"`
		Result   map[string]any `json:"result,omitempty"`
		Output   []string       `json:"output"`
	}{jsonVersion, j.command, code, j.result, lines}
	enc := json.NewEncoder(j.out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return codeError
	}
	return code
}

// wantsJSON reports whether args have the flag -json (before "--").
func wantsJSON(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if n, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); strings.HasPrefix(a, "-") && n == "json" {
			return true
		}
	}
	return false
}

// registerJSON registers -json on fs for c (not a raw command, not one of noJSON, not a command with its own -json),
// and reports whether it did.
func registerJSON(c *command, fs *flag.FlagSet, p *bool) bool {
	if c.raw || c.noJSON || c.renamed || fs.Lookup("json") != nil {
		return false
	}
	fs.BoolVar(p, "json", false, jsonHelp)
	return true
}

// takeJSON removes the flag -json from args (before "--") and sets *p: a command that is not interspersed reads the
// words after its first argument itself, and -json can be among them.
func takeJSON(args []string, p *bool) []string {
	out := make([]string, 0, len(args))
	for i, a := range args {
		if a == "--" {
			return append(out, args[i:]...)
		}
		if a == "-json" || a == "--json" || a == "-json=true" || a == "--json=true" {
			*p = true
			continue
		}
		out = append(out, a)
	}
	return out
}

// jsonResult is the JSON output of the command with this standard output, or nil without -json.
func jsonResult(w io.Writer) *jsonOut {
	if j, ok := w.(*jsonOut); ok && j.on {
		return j
	}
	return nil
}

// set sets a field of the result.
func (j *jsonOut) set(key string, v any) {
	if j.result == nil {
		j.result = map[string]any{}
	}
	j.result[key] = v
}

// jsonChange sets the result "change" of a change set (with -json): state (applied, proposed, refused, signing, or a
// state of a change set), and change_set, revision, needs, guard when they are known.
func jsonChange(w io.Writer, v map[string]any) {
	if j := jsonResult(w); j != nil {
		j.set("change", v)
	}
}

// protoJSON is a list of protobuf messages in their JSON form (the field names of the .proto files; a field with its
// zero value is absent; a 64-bit number is a string).
func protoJSON[T proto.Message](l []T) []json.RawMessage {
	out := make([]json.RawMessage, 0, len(l))
	for _, m := range l {
		b, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(m)
		if err != nil {
			b = []byte("null")
		}
		out = append(out, b)
	}
	return out
}

// terminalOf is the terminal of the output w for a question: the file of w, or with -json the standard error (the
// lines go there too). nil: no terminal file.
func terminalOf(w io.Writer) *os.File {
	if j, ok := w.(*jsonOut); ok {
		w = j.tee
		if j.direct {
			w = j.out
		}
	}
	f, _ := w.(*os.File)
	return f
}
