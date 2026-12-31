package userdocs

import (
	"bufio"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var (
	mdLink      = regexp.MustCompile(`\]\(([^)\s#]*)#([^)\s]+)\)`)
	codeDocLink = regexp.MustCompile(`doc/[a-z0-9/-]+\.md#[a-z0-9-]+`)
	anchorDrop  = regexp.MustCompile(`[^\p{L}\p{N}\s_-]`)
)

// slug is the anchor that GitHub makes from a heading: lower case, no punctuation, a hyphen for each space.
func slug(heading string) string {
	s := strings.ToLower(strings.TrimSpace(heading))
	s = anchorDrop.ReplaceAllString(s, "")
	return strings.ReplaceAll(s, " ", "-")
}

// anchors gives the anchors of the headings of a page, with "-1", "-2" for the same heading again. Headings in a
// fenced block do not count.
func anchors(text string) map[string]bool {
	out := map[string]bool{}
	seen := map[string]int{}
	fence := false
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fence = !fence
			continue
		}
		if fence || !strings.HasPrefix(line, "#") {
			continue
		}
		h := strings.TrimLeft(line, "#")
		if !strings.HasPrefix(h, " ") {
			continue
		}
		a := slug(h)
		if n := seen[a]; n > 0 {
			out[a+"-"+strconv.Itoa(n)] = true
		} else {
			out[a] = true
		}
		seen[a]++
	}
	return out
}

// TestAnchorsResolve: each link to a section (page.md#section, #section) goes to a heading of the page. The links of
// the Go code to doc/…md#section count too (for example the runbook of an alert). A renamed heading broke links
// before, and the link test of the files did not see it.
func TestAnchorsResolve(t *testing.T) {
	if got := slug("The minimal build (`magrathea-agent`) for devices, 2/2"); got != "the-minimal-build-magrathea-agent-for-devices-22" {
		t.Fatalf("slug: %q", got)
	}
	pages, err := Pages()
	if err != nil {
		t.Fatal(err)
	}
	of := map[string]map[string]bool{}
	text := map[string]string{}
	for _, p := range pages {
		b, err := fs.ReadFile(FS, p.Path)
		if err != nil {
			t.Fatal(err)
		}
		text[p.Path] = string(b)
		of[p.Path] = anchors(string(b))
	}
	check := func(where, page, anchor string) {
		a, ok := of[page]
		if !ok {
			return // not a page of the documentation (the file link test checks it)
		}
		if !a[anchor] {
			t.Errorf("%s: link to %s#%s: the page has no such heading", where, page, anchor)
		}
	}
	for _, p := range pages {
		for _, m := range mdLink.FindAllStringSubmatch(text[p.Path], -1) {
			target := p.Path
			if m[1] != "" {
				if strings.Contains(m[1], "://") {
					continue
				}
				target = path.Clean(path.Join(path.Dir(p.Path), m[1]))
			}
			check(p.Path, target, m[2])
		}
	}
	// The source of the Go code; a build without it (another system) skips this part.
	for _, dir := range []string{"../../cmd", "../../internal", "../../mobile"} {
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range codeDocLink.FindAllString(string(b), -1) {
				page, anchor, _ := strings.Cut(m, "#")
				check(strings.TrimPrefix(p, "../../"), page, anchor)
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
}
