// Package userdocs gives the user documentation that is in the binary (plans/22): the list of the pages, one
// page, and the whole tree as files. A link to a file that is not in the binary (plans/, adr/, third_party/)
// becomes text with its path in the repository, so that no link of a written tree points to a missing file.
package userdocs

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	magrathea "github.com/scm2342/magrathea"
)

// FS is the documentation (tests replace it).
var FS fs.FS = magrathea.Docs

// Page is one page: its path (for example doc/admin/policy.md) and the title (its first heading).
type Page struct {
	Path, Title string
}

// Pages returns the pages, README.md first, then the paths of doc/ in order.
func Pages() ([]Page, error) {
	var out []Page
	err := fs.WalkDir(FS, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".md") {
			return err
		}
		b, err := fs.ReadFile(FS, p)
		if err != nil {
			return err
		}
		out = append(out, Page{Path: p, Title: title(b)})
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].Path == "README.md") != (out[j].Path == "README.md") {
			return out[i].Path == "README.md"
		}
		return out[i].Path < out[j].Path
	})
	return out, err
}

func title(b []byte) string {
	s := bufio.NewScanner(bytes.NewReader(b))
	for s.Scan() {
		if t, ok := strings.CutPrefix(s.Text(), "# "); ok {
			return strings.TrimSpace(t)
		}
	}
	return ""
}

// Resolve returns the path of a page: the path itself, or without doc/ and .md (admin/policy → doc/admin/policy.md).
func Resolve(name string) (string, error) {
	name = strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(name)), "/")
	for _, c := range []string{name, name + ".md", "doc/" + name, "doc/" + name + ".md", path.Join("doc", name, "README.md")} {
		if st, err := fs.Stat(FS, c); err == nil && !st.IsDir() && strings.HasSuffix(c, ".md") {
			return c, nil
		}
	}
	return "", fmt.Errorf("userdocs: no page %q (magrathea docs lists them)", name)
}

// Read returns the text of a page (Resolve), with the links outside of the documentation as text.
func Read(name string) (string, error) {
	p, err := Resolve(name)
	if err != nil {
		return "", err
	}
	b, err := fs.ReadFile(FS, p)
	if err != nil {
		return "", err
	}
	return outsideLinks(p, string(b)), nil
}

var linkRe = regexp.MustCompile(`\[([^\]]*)\]\(([^)\s#]*)(#[^)\s]*)?\)`)

// outsideLinks replaces each relative link of the page p to a file outside of FS by its text and the path in the
// repository.
func outsideLinks(p, text string) string {
	return linkRe.ReplaceAllStringFunc(text, func(m string) string {
		g := linkRe.FindStringSubmatch(m)
		target := g[2]
		if target == "" || strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
			return m
		}
		full := path.Clean(path.Join(path.Dir(p), target))
		if strings.HasPrefix(full, "../") {
			return m
		}
		if _, err := fs.Stat(FS, full); err == nil {
			return m
		}
		if g[1] == "`"+target+"`" || strings.Trim(g[1], "`") == target {
			return fmt.Sprintf("%s (in the repository)", g[1])
		}
		return fmt.Sprintf("%s (%s in the repository)", g[1], full)
	})
}

// Write writes README.md and doc/ into dir (dir is made; an existing file is not changed).
func Write(dir string) ([]string, error) {
	pages, err := Pages()
	if err != nil {
		return nil, err
	}
	var written []string
	for _, pg := range pages {
		text, err := Read(pg.Path)
		if err != nil {
			return written, err
		}
		dest := filepath.Join(dir, filepath.FromSlash(pg.Path))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return written, err
		}
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, fs.ErrExist) {
			return written, fmt.Errorf("userdocs: %s exists", dest)
		}
		if err != nil {
			return written, err
		}
		_, werr := f.WriteString(text)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return written, werr
		}
		written = append(written, dest)
	}
	return written, nil
}
