package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/scm2342/magrathea/internal/admin"
	"google.golang.org/protobuf/encoding/protojson"
)

// changeMain runs magrathea change list|show|rollback.
func changeMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("magrathea change", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", clientDefaultDir(), "state directory of the agent of this device")
	socket := fs.String("socket", "", "agent socket (default "+defaultSocket+")")
	limit := fs.Uint("n", 20, "number of revisions")
	yes := fs.Bool("yes", false, "roll back without a question (the review is still shown)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	usage := func() int {
		fmt.Fprintln(stderr, "usage: magrathea change list [-n N] | show <revision> | rollback <revision>")
		return 2
	}
	if fs.NArg() < 1 {
		return usage()
	}
	fail := func(err error) int {
		fmt.Fprintf(stderr, "magrathea change: %v\n", err)
		return 1
	}
	c, err := openClient(*dir, *socket)
	if err != nil {
		return fail(err)
	}
	c.Confirm = reviewer(stdout, *yes)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	switch fs.Arg(0) {
	case "list":
		revs, err := c.Revisions(ctx, uint32(*limit))
		if err != nil {
			return fail(err)
		}
		for _, r := range revs {
			rev := "irreversible"
			if r.GetReversible() {
				rev = "reversible"
			}
			author := r.GetAuthorLogin()
			if r.GetNumber() == 0 {
				author, rev = "(init)", "-"
			}
			fmt.Fprintf(stdout, "%5d  %s  %-12s %-12s %s\n", r.GetNumber(),
				time.UnixMilli(r.GetAppliedMs()).UTC().Format(time.RFC3339), author, rev, hex.EncodeToString(r.GetHash())[:16])
		}
		if !admin.ChainOK(revs) {
			return fail(fmt.Errorf("the hash chain of the revisions is broken"))
		}
		return 0
	case "show", "rollback":
		if fs.NArg() != 2 {
			return usage()
		}
		n, err := strconv.ParseUint(fs.Arg(1), 10, 64)
		if err != nil {
			return usage()
		}
		if fs.Arg(0) == "rollback" {
			rev, err := c.Rollback(ctx, n)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "Revision %d reverted: revision %d\n", n, rev)
			return 0
		}
		r, err := c.Revision(ctx, n)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Revision %d by %s at %s, change set %s\nhash %x\nprev %x\nOperations:\n", r.GetNumber(),
			r.GetAuthorLogin(), time.UnixMilli(r.GetAppliedMs()).UTC().Format(time.RFC3339), r.GetChangeSetId(), r.GetHash(), r.GetPrevHash())
		for _, op := range r.GetOperations() {
			fmt.Fprintf(stdout, "  %s\n", protojson.Format(op))
		}
		if r.GetReversible() {
			fmt.Fprintln(stdout, "Undo (magrathea change rollback):")
			for _, op := range r.GetUndo() {
				fmt.Fprintf(stdout, "  %s\n", protojson.Format(op))
			}
		} else {
			fmt.Fprintln(stdout, "Not reversible.")
		}
		return 0
	}
	return usage()
}
