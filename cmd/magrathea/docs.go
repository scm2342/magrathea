//go:build !magrathea_agent

package main

// magrathea docs: the user documentation that is in the binary (plans/22), for a user without the repository.

import (
	"flag"
	"fmt"
	"strings"

	"github.com/scm2342/magrathea/internal/userdocs"
)

const docsUsage = "usage: magrathea docs [<page> | -out <dir> | search [-prefix <path>] [-regex] [-limit <n>] [--] <words>]"

// docsHelp is the help of magrathea docs (CLI-03, plan 67 B20).
const docsHelp = docsUsage + `

Show the user documentation in this binary: without an argument the list of the pages, else a page. search finds
words in the pages. -out writes all pages into a directory as Markdown files.
`

// docsSearch is magrathea docs search: the matches with the page, the line, the section and the lines around them.
// The exit code is 1 without a match (as grep).
func docsSearch(args []string, x cmdIO) int {
	fs := flag.NewFlagSet("docs search", flag.ContinueOnError)
	fs.SetOutput(x.stderr)
	prefix := fs.String("prefix", "", "only the pages under this `path`, for example admin/ or user/")
	regex := fs.Bool("regex", false, "the query is a regular expression (RE2), not words")
	limit := fs.Int("limit", 20, "the most matches (at most 50)")
	if fs.Parse(args) != nil || fs.NArg() == 0 {
		fmt.Fprintln(x.stderr, docsUsage)
		return 2
	}
	m, err := userdocs.Search(strings.Join(fs.Args(), " "), userdocs.SearchOptions{Regex: *regex, Prefix: *prefix,
		Limit: *limit})
	if err != nil {
		fmt.Fprintf(x.stderr, "magrathea docs search: %v\n", err)
		return 2
	}
	if len(m) == 0 {
		fmt.Fprintln(x.stdout, "No match. All words must be in the same section; try fewer words.")
		return 1
	}
	for _, r := range m {
		fmt.Fprintf(x.stdout, "%s:%d  %s › %s\n", r.Page, r.Line, r.Title, r.Section)
		for _, l := range r.Context {
			fmt.Fprintf(x.stdout, "    %s\n", l)
		}
	}
	if want := *limit; len(m) >= min(map[bool]int{true: 20, false: want}[want <= 0], 50) {
		fmt.Fprintln(x.stdout, "(more matches may exist: give more words, -prefix or a higher -limit)")
	}
	fmt.Fprintln(x.stdout, "Show a page: magrathea docs <page>")
	return 0
}

func docsMain(fs *flag.FlagSet, x cmdIO) func() int {
	out := fs.String("out", "", "write README.md and doc/ into this `dir`ectory (Markdown files)")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(x.stderr, "magrathea docs: %v\n", err)
			return exitCode(err)
		}
		switch {
		case *out == "" && fs.NArg() >= 1 && fs.Arg(0) == "search": // question 434
			return docsSearch(fs.Args()[1:], x)
		case *out != "" && fs.NArg() == 0:
			files, err := userdocs.Write(*out)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(x.stdout, "%d pages in %s (start: README.md)\n", len(files), *out)
		case *out == "" && fs.NArg() == 1:
			text, err := userdocs.Read(fs.Arg(0))
			if err != nil {
				return fail(err)
			}
			fmt.Fprint(x.stdout, text)
		case *out == "" && fs.NArg() == 0:
			pages, err := userdocs.Pages()
			if err != nil {
				return fail(err)
			}
			t := newTable(x.stdout, "PAGE", "TITLE")
			for _, p := range pages {
				t.row(p.Path, p.Title)
			}
			t.flush()
			fmt.Fprintln(x.stdout, "Show a page: magrathea docs <page> (for example admin/policy); all as files: magrathea docs -out <dir>;")
			fmt.Fprintln(x.stdout, "search: magrathea docs search [-prefix admin/] [-regex] [-limit n] <words>")
		default:
			fmt.Fprintln(x.stderr, docsUsage)
			return 2
		}
		return 0
	}
}
