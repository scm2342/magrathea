package mcp

import (
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// internalRef matches a reference that only the developers can read: a plan, a release, a question, an ADR or the
// ID of a finding. The AI can read only the embedded documentation, and it repeats such references to the user.
var internalRef = regexp.MustCompile(`plan [0-9]|plans/|release 0\.|question [0-9]|ADR-|§|\b(S|SR|F|H|M|R|E|MCP|TUI|GUI|CLI|ANDROID)-[0-9]`)

// TestNoInternalReferences (MCP-05): the texts that the AI sees have no references to plans, releases, questions,
// ADRs or findings: the instructions, the descriptions and the JSON schemas of the tools, and each string literal of
// the package (error texts, guard rails, results).
func TestNoInternalReferences(t *testing.T) {
	rules := func(string, string, map[string]any, string) (string, error) { return "", nil }
	for _, local := range []bool{false, true} {
		cs := connect2(t, &fake{}, Options{Local: local, RulesTest: rules})
		if r := cs.InitializeResult(); internalRef.MatchString(r.Instructions) {
			t.Errorf("instructions (local %v): %q", local, internalRef.FindString(r.Instructions))
		}
		res, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range res.Tools {
			if m := internalRef.FindString(tool.Description); m != "" {
				t.Errorf("%s: description: %q", tool.Name, m)
			}
			for what, sch := range map[string]any{"input": tool.InputSchema, "output": tool.OutputSchema} {
				b, err := json.Marshal(sch)
				if err != nil {
					t.Fatal(err)
				}
				if m := internalRef.FindString(string(b)); m != "" {
					t.Errorf("%s: %s schema: %q", tool.Name, what, m)
				}
			}
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0) // without comments: they may keep references
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
				s, err := strconv.Unquote(lit.Value)
				if err != nil {
					s = lit.Value
				}
				if m := internalRef.FindString(s); m != "" {
					t.Errorf("%s: string %q", fset.Position(lit.Pos()), m)
				}
			}
			return true
		})
	}
}

// TestRecordOrder (MCP-17): tail_logs and get_traces say the order of their records (the ring buffers of a server
// node give the oldest first).
func TestRecordOrder(t *testing.T) {
	res, err := connect2(t, &fake{}, Options{}).ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"tail_logs": "the oldest first", "get_traces": "the oldest first"}
	for _, tool := range res.Tools {
		if w, ok := want[tool.Name]; ok {
			delete(want, tool.Name)
			if !strings.Contains(tool.Description, w) {
				t.Errorf("%s: %q", tool.Name, tool.Description)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("no tools %v", want)
	}
}
