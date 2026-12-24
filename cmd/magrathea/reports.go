//go:build !magrathea_agent

package main

// magrathea reports (release 0.53, plan 65 §3, §7): the reporting grant of this device. The agent accepts it for the
// device; it sends only the data that the accepted version permits.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
)

const reportsUsage = `usage: magrathea reports [-dir <dir>] [-socket <path>] [grant [show|accept|withdraw] [-hash <h>]
                         [-no-pager] | sent | reads | export]
  reports                             the reporting grant of this device and its state
  reports sent                        the reports that this device sent in the last 24 hours
  reports reads                       who read the identified values of your devices (the reader, the origin, the
                                      classes, the time range), for the retention of the audit log
  reports export                      the reads and the stored values of your devices as JSON
  reports service on [-class c,…] [-hash <h>]
                                      a service device (root): the local consent to the reports that an owner
                                      requested (default: all classes of the version); reports service off ends it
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
	dir := fs.String("dir", clientDefaultDir(), dirHelp)
	return func() int {
		args := fs.Args()
		if helpRequested(args) {
			return showHelp(fs, x.stdout)
		}
		if len(args) == 0 {
			args = []string{"grant", "status"}
		}
		switch {
		case args[0] == "grant":
			return reportsGrant(x, *socket, args[1:])
		case args[0] == "service":
			return reportsService(x, *socket, args[1:])
		case len(args) == 1 && (args[0] == "sent" || args[0] == "reads" || args[0] == "export"):
			return reportsOwn(x, *dir, *socket, args[0])
		}
		fmt.Fprint(x.stderr, reportsUsage)
		return 2
	}
}

// reportsOwn is magrathea reports sent|reads|export: the reports of this device and the reads of the own devices
// (plan 65 §7).
func reportsOwn(x cmdIO, dir, socket, sub string) int {
	fail := func(err error) int {
		fmt.Fprintf(x.stderr, "magrathea reports: %v\n", err)
		return 1
	}
	c, err := openClient(dir, socket)
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if sub == "sent" {
		sent, err := c.LocalSentReports(ctx)
		if err != nil {
			return fail(err)
		}
		if len(sent) == 0 {
			fmt.Fprintln(x.stdout, "This device sent no report in the last 24 hours (the agent keeps them in its memory).")
		}
		for _, s := range sent {
			for _, l := range admin.SentReportLines(s.GetTimeMs(), s.GetReport()) {
				fmt.Fprintln(x.stdout, cleanLines(l))
			}
		}
		return 0
	}
	own, vals, err := c.OwnReports(ctx)
	if err != nil {
		return fail(err)
	}
	if sub == "export" {
		b, err := protojson.MarshalOptions{Multiline: true}.Marshal(&apiv1.ListOwnReportsResponse{Reads: own.GetReads()})
		if err != nil {
			return fail(err)
		}
		var values []json.RawMessage
		for _, r := range vals.Reports {
			v, err := protojson.Marshal(r)
			if err != nil {
				return fail(err)
			}
			values = append(values, v)
		}
		out, err := json.MarshalIndent(map[string]any{"reads": json.RawMessage(b), "values": values,
			"missing_nodes": vals.Missing, "truncated_nodes": vals.Truncated}, "", "  ")
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(x.stdout, string(out))
		if len(vals.Missing) > 0 {
			fmt.Fprintf(x.stderr, "Incomplete: no answer from the server nodes %s.\n", strings.Join(vals.Missing, ", "))
		}
		if t := vals.TruncatedText(); t != "" {
			fmt.Fprintln(x.stderr, t)
		}
		return 0
	}
	if len(own.GetReads()) == 0 {
		fmt.Fprintln(x.stdout, "Nobody read the identified values of your devices (in the retention of the audit log).")
	}
	for _, r := range own.GetReads() {
		fmt.Fprintln(x.stdout, cleanLines(admin.ReadLine(r)))
	}
	fmt.Fprintln(x.stdout, "\nWho can read the identified values now (the login and the classes):")
	if len(own.GetReaders()) == 0 {
		fmt.Fprintln(x.stdout, "  nobody")
	}
	for _, r := range own.GetReaders() {
		fmt.Fprintln(x.stdout, "  "+cleanLines(admin.ReaderLine(r)))
	}
	return 0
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
	if c := g.GetConsentClasses(); len(c) > 0 {
		fmt.Fprintf(out, "  the local consent of this service device: %s\n", strings.Join(c, ", "))
	}
	switch {
	case g.GetAcceptedMs() == 0:
		fmt.Fprintln(out, "  this device did not accept this version (magrathea reports grant accept; a service "+
			"device: sudo magrathea reports service on)")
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
		group("sent"), group("reads"), group("export"), group("service", group("on"), group("off")),
	}}
}

// reportsService is magrathea reports service on|off (plan 65 §3.5): the local consent of the admin of a service
// device to the reports that an owner requested.
func reportsService(x cmdIO, socket string, args []string) int {
	fs := flag.NewFlagSet("reports service", flag.ContinueOnError)
	fs.SetOutput(x.stderr)
	classes := fs.String("class", "", "on: the classes, separated by commas (default: all classes of the version)")
	hash := fs.String("hash", "", "on: the full hash of the version (hex), without a question")
	if len(args) == 0 || (args[0] != "on" && args[0] != "off") || fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		fmt.Fprint(x.stderr, reportsUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(x.stderr, "magrathea reports service: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	s, err := admin.DialSocket(ctx, frontendSocket(socket))
	if err != nil {
		return fail(fmt.Errorf("agent socket: %w (is the agent running?)", err))
	}
	if args[0] == "off" {
		// S-508 (SR-2026-12-23): on a device of a user the same call withdraws the reporting grant of the user; that
		// needs the question of magrathea reports grant withdraw.
		st, err := s.Status(ctx)
		if err != nil {
			return fail(err)
		}
		if st.GetUserDevice() {
			return fail(errors.New("this is a device of a user, not a service device: magrathea reports grant " +
				"withdraw withdraws the reporting grant"))
		}
		if _, err := s.SetGrant(ctx, consent.TypeReporting, nil, false); err != nil {
			return fail(err)
		}
		fmt.Fprintln(x.stdout, "Off: this device sends no report.")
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
		return fail(errors.New("no owner requested the reports of this device (magrathea admin reports service)"))
	}
	if *hash != "" {
		if !strings.EqualFold(*hash, hex.EncodeToString(g.GetHash())) {
			return fail(fmt.Errorf("the hash is not the hash of the current version %d: %x", g.GetVersion(), g.GetHash()))
		}
	} else {
		doc := &apiv1.Document{Id: g.GetDocumentId(), Title: g.GetTitle(), Text: g.GetText(), Version: g.GetVersion(),
			Hash: g.GetHash()}
		if err := showDocument(x, doc, true); err != nil {
			return fail(err)
		}
		fmt.Fprintf(x.stderr, "\nThis device sends the reports of version %d of %q (hash %x)? Type yes: ", g.GetVersion(),
			cleanLines(g.GetTitle()), g.GetHash()[:8])
		if !readYes(x) {
			return fail(errors.New("not on (-hash <h> turns it on without a question)"))
		}
	}
	var list []string
	if *classes != "" {
		list = strings.Split(*classes, ",")
	}
	if err := s.SetServiceReporting(ctx, g.GetDocumentId(), g.GetHash(), list); err != nil {
		return fail(err)
	}
	fmt.Fprintln(x.stdout, "On: this device sends the reports of this version.")
	return 0
}
