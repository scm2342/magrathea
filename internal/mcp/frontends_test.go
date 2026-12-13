package mcp

import (
	"bufio"
	"context"
	"os"
	"strings"
	"testing"
)

// TestFrontendsTableTools (E-06, SR-2026-12-13): each tool of MCP that the table of the frontends
// (cmd/magrathea/frontends.txt, plan 55 §2) names exists (in the server of the network or of the own device).
func TestFrontendsTableTools(t *testing.T) {
	have := map[string]bool{}
	rules := func(string, string, map[string]any, string) (string, error) { return "", nil }
	for _, local := range []bool{false, true} {
		cs := connect2(t, &fake{}, Options{Local: local, RulesTest: rules})
		res, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range res.Tools {
			have[tool.Name] = true
		}
	}
	f, err := os.Open("../../cmd/magrathea/frontends.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		cols := strings.Split(sc.Text(), "\t")
		if len(cols) != 4 || strings.HasPrefix(cols[0], "#") {
			continue
		}
		n++
		v := strings.TrimSpace(cols[3])
		if strings.HasPrefix(v, "no: ") || strings.HasPrefix(v, "partial: ") || v == "gap" {
			continue
		}
		head, _, _ := strings.Cut(v, " (")
		for _, name := range strings.Split(head, ",") {
			if name = strings.TrimSpace(name); !have[name] {
				t.Errorf("%s: MCP has no tool %q (%q)", cols[0], name, v)
			}
		}
	}
	if sc.Err() != nil || n == 0 {
		t.Fatalf("frontends.txt: %v, %d lines", sc.Err(), n)
	}
}
