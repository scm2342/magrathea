package userdocs

// The search in the documentation (release 0.40.1, question 434): a plain search over the pages of the binary, for
// the MCP tool search_documentation and for magrathea docs search. The pages are small (about 400 KB): no index.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
)

// SearchOptions are the options of Search.
type SearchOptions struct {
	Regex  bool   // the query is a regular expression (RE2), not words
	Prefix string // only the pages under this path, for example admin/ or doc/user/
	Limit  int    // the most matches (default 20, at most 50)
}

// Match is one line that matches: the page, its title, the heading of its section, the line number (from 1), and
// the lines around it.
type Match struct {
	Page    string   `json:"page"`
	Title   string   `json:"title"`
	Section string   `json:"section"`
	Line    int      `json:"line"`
	Context []string `json:"context"`
}

const (
	maxQuery     = 200
	maxLine      = 200
	contextLines = 2
	defaultLimit = 20
	maximumLimit = 50
)

// headingRE is a Markdown heading: one to six #, a space, the text.
var headingRE = regexp.MustCompile(`^#{1,6} +(\S.*)$`)

// Search finds the query in the pages. Words: all words (without case) must be in the same section; the matches are
// the lines of the section with one of the words. A regular expression: the lines that match it.
func Search(query string, o SearchOptions) ([]Match, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, errors.New("userdocs: an empty query")
	}
	if len(query) > maxQuery {
		return nil, fmt.Errorf("userdocs: the query is longer than %d characters", maxQuery)
	}
	limit := o.Limit
	if limit <= 0 {
		limit = defaultLimit
	}
	limit = min(limit, maximumLimit)
	var re *regexp.Regexp
	var words []string
	if o.Regex {
		var err error
		if re, err = regexp.Compile("(?i)" + query); err != nil {
			return nil, fmt.Errorf("userdocs: the regular expression: %w", err)
		}
	} else {
		words = strings.Fields(strings.ToLower(query))
	}
	pages, err := Pages()
	if err != nil {
		return nil, err
	}
	prefix := strings.TrimPrefix(o.Prefix, "doc/")
	var out []Match
	for _, p := range pages {
		if prefix != "" && !strings.HasPrefix(strings.TrimPrefix(p.Path, "doc/"), prefix) {
			continue
		}
		b, err := fs.ReadFile(FS, p.Path)
		if err != nil {
			return nil, err
		}
		lines := splitLines(b)
		for _, sec := range sections(lines) {
			text := strings.ToLower(strings.Join(lines[sec.from:sec.to], "\n"))
			if re == nil && !containsAll(text, words) {
				continue
			}
			for i := sec.from; i < sec.to; i++ {
				l := strings.ToLower(lines[i])
				if (re != nil && !re.MatchString(lines[i])) || (re == nil && !containsAny(l, words)) {
					continue
				}
				out = append(out, Match{Page: p.Path, Title: p.Title, Section: sec.heading, Line: i + 1,
					Context: around(lines, i)})
				if len(out) >= limit {
					return out, nil
				}
			}
		}
	}
	return out, nil
}

type section struct {
	heading  string
	from, to int // the lines [from, to)
}

// sections splits a page at its headings (not in a code block). The lines before the first heading are a section
// without a heading.
func sections(lines []string) []section {
	var out []section
	cur := section{}
	fence := false
	for i, l := range lines {
		if strings.HasPrefix(strings.TrimSpace(l), "```") {
			fence = !fence
		}
		if m := headingRE.FindStringSubmatch(l); !fence && m != nil {
			cur.to = i
			if cur.to > cur.from {
				out = append(out, cur)
			}
			cur = section{heading: strings.TrimSpace(m[1]), from: i}
		}
	}
	cur.to = len(lines)
	if cur.to > cur.from {
		out = append(out, cur)
	}
	return out
}

func splitLines(b []byte) []string {
	var out []string
	s := bufio.NewScanner(bytes.NewReader(b))
	s.Buffer(make([]byte, 64*1024), 1024*1024)
	for s.Scan() {
		out = append(out, s.Text())
	}
	return out
}

func containsAll(text string, words []string) bool {
	for _, w := range words {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}

func containsAny(text string, words []string) bool {
	for _, w := range words {
		if strings.Contains(text, w) {
			return true
		}
	}
	return false
}

// around returns the line i with contextLines lines before and after, each at most maxLine characters.
func around(lines []string, i int) []string {
	var out []string
	for j := max(0, i-contextLines); j <= min(len(lines)-1, i+contextLines); j++ {
		l := lines[j]
		if r := []rune(l); len(r) > maxLine {
			l = string(r[:maxLine]) + "…"
		}
		out = append(out, l)
	}
	return out
}
