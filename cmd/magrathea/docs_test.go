//go:build !magrathea_agent

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDocs (plans/22): the list of the pages, one page, and the tree as files.
func TestDocs(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"docs"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "doc/getting-started.md") {
		t.Fatalf("list: %d %q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"docs", "admin/policy"}, &out, &errb); code != 0 || !strings.HasPrefix(out.String(), "# Policy") {
		t.Fatalf("page: %d %q", code, out.String()[:min(80, out.Len())])
	}
	dir := filepath.Join(t.TempDir(), "docs")
	out.Reset()
	if code := run([]string{"docs", "-out", dir}, &out, &errb); code != 0 {
		t.Fatalf("-out: %d %s", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "doc", "admin", "server-nodes.md")); err != nil {
		t.Error(err)
	}
	if code := run([]string{"docs", "nosuchpage"}, &out, &errb); code != 1 {
		t.Errorf("unknown page: %d", code)
	}
}

// TestDocsSearch (question 434): magrathea docs search finds a flag with its page, section and line; -prefix,
// -regex and a missing query.
func TestDocsSearch(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"docs", "search", "-prefix", "admin/", "--", "-detailed-exitcode"}, &out, &errb); code != 0 ||
		!strings.Contains(out.String(), "doc/admin/config.md:") {
		t.Fatalf("search: %d %q %q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := run([]string{"docs", "search", "-regex", `tcp/\d+`}, &out, &errb); code != 0 || out.Len() == 0 {
		t.Errorf("regex: %d %q", code, errb.String())
	}
	out.Reset()
	if code := run([]string{"docs", "search", "nothing-like-this-anywhere"}, &out, &errb); code != 1 ||
		!strings.Contains(out.String(), "No match") {
		t.Errorf("no match: %d %q", code, out.String())
	}
	if code := run([]string{"docs", "search"}, &out, &errb); code != 2 {
		t.Errorf("no query: %d", code)
	}
}
