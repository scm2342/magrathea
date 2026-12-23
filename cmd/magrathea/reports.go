package main

// magrathea reports (release 0.53, plan 65 §3, §7): the reporting grant of this device. The agent accepts it for the
// device; it sends only the data that the accepted version permits.

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
)

const reportsUsage = `usage: magrathea reports [-socket <path>] [grant [show|accept|withdraw] [-hash <h>] [-no-pager]]
  reports                             the reporting grant of this device and its state
  reports grant show                  the text of the reporting grant: what this device sends, who reads it
  reports grant accept [-hash <h>]    accept the version that you read (the user who joined, root, or the
                                      password of an admin); a version that is narrower in each setting the
                                      agent accepts itself, with a notice
  reports grant withdraw              withdraw the grant: this device sends no report from then on; when the
                                      network requires the grant, this device then loses the access at once
`

// reportsMain runs `magrathea reports` through the agent socket.
func reportsMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	return func() int {
		args := fs.Args()
		if helpRequested(args) {
			return showHelp(fs, x.stdout)
		}
		if len(args) == 0 {
			args = []string{"grant", "status"}
		}
		if args[0] != "grant" {
			fmt.Fprint(x.stderr, reportsUsage)
			return 2
		}
		return reportsGrant(x, *socket, args[1:])
	}
}

// reportsGrant is magrathea reports grant [show|accept|withdraw].
func reportsGrant(x cmdIO, socket string, args []string) int {
	fs := flag.NewFlagSet("reports grant", flag.ContinueOnError)
	fs.SetOutput(x.stderr)
	hash := fs.String("hash", "", "accept: the full hash of the version (hex), without a question")
	noPager := fs.Bool("no-pager", false, "show: print the text, no pager")
	sub := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 ||
		(sub != "show" && sub != "accept" && sub != "withdraw" && sub != "status") {
		fmt.Fprint(x.stderr, reportsUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(x.stderr, "magrathea reports: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s, err := admin.DialSocket(ctx, frontendSocket(socket))
	if err != nil {
		return fail(fmt.Errorf("agent socket: %w (is the agent running?)", err))
	}
	if sub == "withdraw" { // local first: the copy of this device, also without a node
		fmt.Fprint(x.stderr, "Withdraw the reporting grant? This device sends no report from then on; when the network "+
			"requires it, this device loses the access to the network at once. Type yes: ")
		if !readYes(x) {
			return fail(errors.New("not withdrawn"))
		}
		if _, err := s.SetGrant(ctx, consent.TypeReporting, nil, false); err != nil {
			return fail(err)
		}
		fmt.Fprintln(x.stdout, "Withdrawn: this device sends no report.")
		return 0
	}
	all, err := s.ListGrants(ctx)
	if err != nil {
		return fail(err)
	}
	var g *localv1.LocalGrant
	for _, lg := range all {
		if lg.GetType() == consent.TypeReporting {
			g = lg
		}
	}
	if g == nil {
		if sub == "accept" {
			return fail(errors.New("the network has no reporting grant for this device"))
		}
		fmt.Fprintln(x.stdout, "The network has no reporting grant for this device: it sends no report.")
		return 0
	}
	doc := &apiv1.Document{Id: g.GetDocumentId(), Title: g.GetTitle(), Text: g.GetText(), Version: g.GetVersion(),
		Hash: g.GetHash()}
	switch sub {
	case "status":
		reportingState(x.stdout, g)
		return 0
	case "show":
		if err := showDocument(x, doc, *noPager); err != nil {
			return fail(err)
		}
		reportingState(x.stdout, g)
		return 0
	}
	if *hash != "" {
		if !strings.EqualFold(*hash, hex.EncodeToString(g.GetHash())) {
			return fail(fmt.Errorf("the hash is not the hash of the current version %d: %x", g.GetVersion(), g.GetHash()))
		}
	} else {
		if err := showDocument(x, doc, true); err != nil {
			return fail(err)
		}
		fmt.Fprintf(x.stderr, "\nAccept version %d of the reporting grant %q (hash %x)? Type yes: ", g.GetVersion(),
			cleanLines(g.GetTitle()), g.GetHash()[:8])
		if !readYes(x) {
			return fail(errors.New("not accepted (-hash <h> accepts without a question)"))
		}
	}
	if _, err := s.SetGrant(ctx, g.GetDocumentId(), g.GetHash(), true); err != nil {
		return fail(err)
	}
	fmt.Fprintln(x.stdout, "Accepted: this device sends the reports of this version.")
	return 0
}

// reportingState prints the state of the reporting grant of this device.
func reportingState(out io.Writer, g *localv1.LocalGrant) {
	fmt.Fprintf(out, "Reporting grant: %q version %d\n", cleanLines(g.GetTitle()), g.GetVersion())
	var classes []string
	for _, c := range g.GetReporting().GetClasses() {
		classes = append(classes, c.GetName()+" ("+c.GetLevel()+")")
	}
	fmt.Fprintf(out, "  sends each %s: %s\n", consent.Words(time.Duration(g.GetReporting().GetIntervalMs())*time.Millisecond),
		strings.Join(classes, ", "))
	switch {
	case g.GetAcceptedMs() == 0:
		fmt.Fprintln(out, "  this device did not accept this version (magrathea reports grant accept)")
	default:
		fmt.Fprintf(out, "  accepted on this device at %s\n", localTime(time.UnixMilli(g.GetAcceptedMs())))
	}
	if n := g.GetNarrowedMs(); n > 0 {
		fmt.Fprintf(out, "  the admin reduced the data that this device reports (accepted by the agent at %s)\n",
			localTime(time.UnixMilli(n)))
	}
	if e := g.GetReporting().GetEndMs(); e > 0 {
		fmt.Fprintf(out, "  the grant ends at %s\n", localTime(time.UnixMilli(e)))
	}
}

func reportsCommand() *command {
	return &command{name: "reports", setup: reportsMain, usage: reportsUsage, subs: []*command{
		group("grant", group("show"), group("accept"), group("withdraw")),
	}}
}
