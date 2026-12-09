package userdocs

import (
	"strings"
	"testing"
	"testing/fstest"
)

// searchFS is a small documentation for the tests of Search.
func searchFS(t *testing.T) {
	t.Helper()
	old := FS
	t.Cleanup(func() { FS = old })
	FS = fstest.MapFS{
		"README.md": {Data: []byte("# Magrathea\n\nThe entry point.\n")},
		"doc/admin/policy.md": {Data: []byte("# The policy\n\nIntro text.\n\n## Rules\n\nA rule has a source and a target.\n" +
			"The port is optional.\n\n```\nallow from group:admins to device:db tcp/22\n```\n\n## Groups\n\nA group has users.\n")},
		"doc/user/join.md": {Data: []byte("# Join a device\n\n## The token\n\nThe join token has a port too.\n")},
	}
}

// TestSearch: all words in one section (case-insensitive), the heading and the line of the match, a match in a code
// block, the prefix, the limit, a regex, an invalid regex and no match.
func TestSearch(t *testing.T) {
	searchFS(t)
	m, err := Search("SOURCE target", SearchOptions{})
	if err != nil || len(m) != 1 || m[0].Page != "doc/admin/policy.md" || m[0].Section != "Rules" || m[0].Line != 7 ||
		m[0].Title != "The policy" {
		t.Fatalf("two words in one section: %+v %v", m, err)
	}
	if !strings.Contains(strings.Join(m[0].Context, "\n"), "The port is optional.") {
		t.Errorf("the context: %q", m[0].Context)
	}
	if m, _ := Search("source users", SearchOptions{}); len(m) != 0 {
		t.Errorf("words of two sections: %+v", m)
	}
	if m, _ := Search("tcp/22", SearchOptions{}); len(m) != 1 || m[0].Section != "Rules" {
		t.Errorf("a code block: %+v", m)
	}
	if m, _ := Search("port", SearchOptions{}); len(m) != 2 {
		t.Errorf("two pages: %+v", m)
	}
	if m, _ := Search("port", SearchOptions{Prefix: "user/"}); len(m) != 1 || m[0].Page != "doc/user/join.md" {
		t.Errorf("the prefix: %+v", m)
	}
	if m, _ := Search("a", SearchOptions{Limit: 2}); len(m) != 2 {
		t.Errorf("the limit: %d", len(m))
	}
	if m, _ := Search(`tcp/\d+`, SearchOptions{Regex: true}); len(m) != 1 {
		t.Errorf("a regex: %+v", m)
	}
	if _, err := Search("(", SearchOptions{Regex: true}); err == nil {
		t.Error("an invalid regex")
	}
	if _, err := Search("  ", SearchOptions{}); err == nil {
		t.Error("an empty query")
	}
	if m, _ := Search("nothing-like-this", SearchOptions{}); len(m) != 0 {
		t.Errorf("no match: %+v", m)
	}
}

// TestSearchReal: the search finds a flag in the documentation of the binary.
func TestSearchReal(t *testing.T) {
	m, err := Search("-detailed-exitcode", SearchOptions{})
	if err != nil || len(m) == 0 {
		t.Fatalf("the flag: %v %v", m, err)
	}
}
