package userdocs

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestPages(t *testing.T) {
	pages, err := Pages()
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) < 15 || pages[0].Path != "README.md" {
		t.Fatalf("%d pages, first %v", len(pages), pages[0])
	}
	seen := map[string]bool{}
	for _, p := range pages {
		if p.Title == "" {
			t.Errorf("%s: no title", p.Path)
		}
		seen[p.Path] = true
	}
	for _, p := range []string{"doc/getting-started.md", "doc/admin/policy.md", "doc/user/join.md"} {
		if !seen[p] {
			t.Errorf("no page %s", p)
		}
	}
}

func TestResolve(t *testing.T) {
	for name, want := range map[string]string{"admin/policy": "doc/admin/policy.md", "doc/admin/policy.md": "doc/admin/policy.md",
		"getting-started": "doc/getting-started.md", "README.md": "README.md", "admin": "doc/admin/README.md",
		"../../etc/passwd": ""} {
		got, err := Resolve(name)
		if got != want || (want == "") != (err != nil) {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
}

// TestWrittenTree: each relative link of the written tree resolves there; a link outside of the documentation is
// text with its path in the repository.
func TestWrittenTree(t *testing.T) {
	dir := t.TempDir()
	files, err := Write(dir)
	if err != nil {
		t.Fatal(err)
	}
	link := regexp.MustCompile(`\]\(([^)\s#]*)(#[^)\s]*)?\)`)
	for _, f := range files {
		b, _ := os.ReadFile(f)
		for _, m := range link.FindAllStringSubmatch(string(b), -1) {
			target := m[1]
			if target == "" || strings.Contains(target, "://") {
				continue
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(f), target)); err != nil {
				rel, _ := filepath.Rel(dir, f)
				t.Errorf("%s: link %s does not resolve", rel, target)
			}
		}
	}
	readme, _ := os.ReadFile(filepath.Join(dir, "README.md"))
	if !strings.Contains(string(readme), "plans/05-roadmap.md in the repository") {
		t.Error("the link to the roadmap is not text with its path")
	}
	if _, err := Write(dir); err == nil {
		t.Error("Write over an existing tree")
	}
}
