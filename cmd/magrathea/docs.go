//go:build !magrathea_agent

package main

// magrathea docs: the user documentation that is in the binary (plans/22), for a user without the repository.

import (
	"flag"
	"fmt"

	"github.com/scm2342/magrathea/internal/userdocs"
)

func docsMain(fs *flag.FlagSet, x cmdIO) func() int {
	out := fs.String("out", "", "write README.md and doc/ into this `dir`ectory (Markdown files)")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(x.stderr, "magrathea docs: %v\n", err)
			return 1
		}
		switch {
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
			for _, p := range pages {
				fmt.Fprintf(x.stdout, "%-36s %s\n", p.Path, p.Title)
			}
			fmt.Fprintln(x.stdout, "Show a page: magrathea docs <page> (for example admin/policy); all as files: magrathea docs -out <dir>")
		default:
			fmt.Fprintln(x.stderr, "usage: magrathea docs [<page> | -out <dir>]")
			return 2
		}
		return 0
	}
}
