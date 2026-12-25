package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestTable (plan 67 B22, CLI-05): a header; a long name moves its column, not the columns of one line only; an empty
// cell is "-".
func TestTable(t *testing.T) {
	var b bytes.Buffer
	tb := newTable(&b, "NAME", "STATE", "NOTES")
	tb.row("db", "active", "")
	tb.row("build-runner-eu-west-17", "pending", "a note with spaces")
	tb.flush()
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "NAME ") {
		t.Fatalf("%q", b.String())
	}
	col := strings.Index(lines[0], "STATE")
	for _, l := range lines[1:] {
		if i := strings.IndexAny(l[col:col+1], "ap"); i != 0 {
			t.Errorf("the column STATE is not aligned: %q", b.String())
		}
	}
	if !strings.HasSuffix(lines[1], " -") || len(strings.Fields(lines[1])) != 3 {
		t.Errorf("an empty cell: %q", lines[1])
	}
}
