//go:build !magrathea_agent

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/netdoc"
	"github.com/scm2342/magrathea/internal/textsafe"
)

const configUsage = "usage: magrathea config export [-types <type,…>] [-out <file>] | plan [-detailed-exitcode] <file>\n"

// configCommand is `magrathea config` (plan 43, ADR-0073): the network configuration as a document.
func configCommand() *command {
	st := &clientCtx{}
	fail := func(stderr io.Writer, err error) int {
		fmt.Fprintf(stderr, "magrathea config: %v\n", err)
		return 1
	}
	return &command{name: "config", usage: configUsage, after: st.done,
		setup: func(fs *flag.FlagSet, x cmdIO) func() int {
			dir := fs.String("dir", clientDefaultDir(), "state `dir`ectory of the agent of this device")
			socket := fs.String("socket", "", "agent socket `file` (default "+defaultSocket+")")
			return func() int {
				c, err := openClient(*dir, *socket)
				if err != nil {
					return fail(x.stderr, err)
				}
				st.c = c
				st.ctx, st.cancel = context.WithTimeout(context.Background(), 2*time.Minute)
				return next
			}
		},
		subs: []*command{
			leaf("export", func(fs *flag.FlagSet, x cmdIO) func() int {
				types := fs.String("types", "", "the object `types`, separated by commas (default: all): "+
					strings.Join(netdoc.Types, ", "))
				out := fs.String("out", "", "write the document to this `file` (mode 0600; default: the standard output)")
				return func() int {
					if fs.NArg() != 0 {
						fmt.Fprint(x.stderr, configUsage)
						return 2
					}
					var list []string
					if *types != "" {
						for _, t := range strings.Split(*types, ",") {
							t = strings.TrimSpace(t)
							if !slices.Contains(netdoc.Types, t) {
								return fail(x.stderr, fmt.Errorf("unknown object type %q (the types: %s)", t,
									strings.Join(netdoc.Types, ", ")))
							}
							list = append(list, t)
						}
					}
					r, err := st.c.ExportDocument(st.ctx, list)
					if err != nil {
						return fail(x.stderr, err)
					}
					if *out == "" {
						_, err = x.stdout.Write(r.GetDocument())
					} else {
						err = os.WriteFile(*out, r.GetDocument(), 0o600)
					}
					if err != nil {
						return fail(x.stderr, err)
					}
					fmt.Fprintf(x.stderr, "revision %d, document hash %x\n", r.GetRevision(), r.GetDocumentHash())
					return 0
				}
			}),
			leaf("plan", func(fs *flag.FlagSet, x cmdIO) func() int {
				detailed := fs.Bool("detailed-exitcode", false, "the exit code 0 without a change, 2 with changes, 1 for an error")
				return func() int {
					if fs.NArg() != 1 {
						fmt.Fprint(x.stderr, configUsage)
						return 2
					}
					doc, err := os.ReadFile(fs.Arg(0))
					if err != nil {
						return fail(x.stderr, err)
					}
					r, err := st.c.PlanDocument(st.ctx, doc)
					if err != nil {
						return fail(x.stderr, err)
					}
					writePlan(x.stdout, r)
					if *detailed && len(r.GetOperations()) > 0 {
						return 2
					}
					return 0
				}
			}),
		}}
}

// writePlan writes the result of a plan: the base revision and the document hash, the changes, the review, the
// deletions and the warnings.
func writePlan(w io.Writer, r *apiv1.PlanResponse) {
	fmt.Fprintf(w, "Base revision %d, document hash %x (%s)\n", r.GetBaseRevision(), r.GetDocumentHash(),
		strings.Join(r.GetTypes(), ", "))
	if len(r.GetOperations()) == 0 {
		fmt.Fprintln(w, "No change: the network is the document.")
	} else {
		fmt.Fprintf(w, "%d changes:\n", len(r.GetLines()))
		for _, l := range r.GetLines() {
			fmt.Fprintln(w, "  "+textsafe.Clean(l))
		}
		if r.GetEffects().GetRiskClass() != 0 {
			for _, l := range admin.ReviewLines(r.GetEffects()) {
				fmt.Fprintln(w, l)
			}
		}
		if n := r.GetDeletions(); n > 0 {
			fmt.Fprintf(w, "Deletions: %d\n", n)
		}
	}
	for _, warn := range r.GetWarnings() {
		fmt.Fprintln(w, "Warning: "+textsafe.Clean(warn))
	}
}
