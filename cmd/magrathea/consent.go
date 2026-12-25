//go:build !magrathea_agent

package main

// The documents (release 0.35, plan 47, ADR-0077): magrathea consent for the user (list, show, accept, withdraw) and
// magrathea admin document|consent for the admins (publish, require, retire, enforce; the view and the export).

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	signv1 "github.com/scm2342/magrathea/gen/magrathea/sign/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devservice"
	"github.com/scm2342/magrathea/internal/ids"
	"github.com/scm2342/magrathea/internal/textsafe"
)

// withdrawQuestion is the question of consent withdraw (S-494: the state machine restricts at once).
const withdrawQuestion = "Withdraw your acceptance of %q? A required document restricts your devices at once: they " +
	"reach only the server nodes until you accept again. Type yes: "

const consentUsage = `usage: magrathea consent [-dir <dir>] [-socket <agent socket>] <command>

The documents of your network: terms of use and announcements that you accept. A required document
that you do not accept restricts your devices after its deadline: they reach only the server nodes.
  list                          the documents of this device and your user, with the deadlines
  show <document>               the text (in a pager; -no-pager prints it)
  accept <document> [-hash <h>] accept the current version: the text first, then the question (-hash: the full hash
                                of the version that you read, without a question)
  withdraw <document>           withdraw your acceptance (a required document restricts your devices at once)
  save <document> [-attachment <number>] [-out <file>]
                                save an attachment (a CA certificate) after the check of the agent; -attachment: the
                                number of the attachment (default 1); -out: the file (default
                                <network>-ca-<fingerprint>.crt); it does not replace a file
The grants of this device (accepted by the device; your own password, polkit): <document> is carrier (this device
carries the traffic of others as a gateway or an exit node) or locked-settings (the settings that the admin locks on
this device), or the ID of such a document. The text names the roles or the locks of this device.
  backup-key show                the backup recipients with a holder, and the challenge to decrypt (age -d)
  backup-key attest [-yes] -recipient <age1pq1...> -code <code>
                                 the holder proves the key of a backup recipient (the step-up)
`

func consentCommand() *command {
	return &command{name: "consent", setup: consentMain, usage: consentUsage,
		words: []string{"list", "show", "accept", "withdraw", "save", "backup-key"}}
}

func consentMain(fs *flag.FlagSet, x cmdIO) func() int {
	dir := fs.String("dir", clientDefaultDir(), dirHelp)
	socket := fs.String("socket", "", socketHelpClient)
	hash := fs.String("hash", "", "accept: the full hash of the version (hex), without a question")
	noPager := fs.Bool("no-pager", false, "show: print the text, no pager")
	number := fs.Int("attachment", 1, "save: the number of the attachment")
	out := fs.String("out", "", "save: the `file` (default: the name that the agent gives)")
	renamedFlag(fs, "n", "attachment")
	renamedFlag(fs, "o", "out")
	yes := fs.Bool("yes", false, "backup-key attest: attest without a question (the review is still shown)")
	return func() int {
		fail := func(err error) int {
			fmt.Fprintf(x.stderr, "magrathea consent: %v\n", err)
			return exitCode(err)
		}
		if fs.NArg() == 0 {
			fmt.Fprint(x.stderr, consentUsage)
			return 2
		}
		if helpRequested(fs.Args()) {
			return showHelp(fs, x.stdout)
		}
		if fs.Arg(0) == "backup-key" { // plan 47 §7.4
			c, err := openClient(*dir, *socket)
			if err != nil {
				return fail(err)
			}
			return consentBackupKey(c, x, fs.Args()[1:], *yes)
		}
		// The flags can also follow the command word and the document (S-121: magrathea consent accept <document>
		// -hash <h>).
		sub := fs.Arg(0)
		if err := fs.Parse(fs.Args()[1:]); err != nil {
			return 2
		}
		args := []string{sub}
		for fs.NArg() > 0 {
			args = append(args, fs.Arg(0))
			if err := fs.Parse(fs.Args()[1:]); err != nil {
				return 2
			}
		}
		if (sub == "list") != (len(args) == 1) || len(args) > 2 {
			fmt.Fprint(x.stderr, consentUsage)
			return 2
		}
		if len(args) == 2 && slices.Contains(consent.DeviceGrantTypes, args[1]) { // plan 47 §6.2, §6.3
			return deviceGrantCommand(x, *socket, args[0], args[1], *hash, *noPager)
		}
		c, err := openClientIn(x.ctx, *dir, *socket)
		if err != nil {
			return fail(err)
		}
		ctx, cancel := x.deadline(60 * time.Second)
		defer cancel()
		if len(args) == 2 && args[0] != "list" {
			if d, err := c.Document(ctx, args[1], nil); err == nil && slices.Contains(consent.DeviceGrantTypes, d.GetType()) {
				return deviceGrantCommand(x, *socket, args[0], d.GetType(), *hash, *noPager)
			} else if err == nil && d.GetType() == consent.TypeDebugGrant && args[0] != "save" {
				// Plan 65 §6: the debug grant is accepted for the device (magrathea debug grant).
				return debugGrant(x, *socket, debugGrantArgs(args[0], *hash, *noPager))
			} else if err == nil && d.GetType() == consent.TypeReporting && args[0] != "save" {
				// Plan 65 §3.4: the reporting grant is accepted for the device (magrathea reports grant).
				return reportsGrant(x, *socket, debugGrantArgs(args[0], *hash, *noPager))
			}
		}
		switch args[0] {
		case "list":
			ds, err := c.OwnDocuments(ctx)
			if err != nil {
				return fail(err)
			}
			if len(ds) == 0 {
				fmt.Fprintln(x.stdout, "No documents.")
				return 0
			}
			t := newTable(x.stdout, "DOCUMENT", "TYPE", "STATE", "TITLE")
			for _, d := range ds {
				t.row(d.GetDocumentId(), d.GetType(), consentState(d, time.Now()), cleanLines(d.GetTitle()))
			}
			t.flush()
			return 0
		case "show":
			d, err := c.Document(ctx, args[1], nil)
			if err != nil {
				return fail(err)
			}
			if err := showDocument(x, d, *noPager); err != nil {
				return fail(err)
			}
			for i := range d.GetAttachments() {
				a, err := c.CheckAttachment(ctx, d, i)
				if err != nil {
					fmt.Fprintf(x.stdout, "\nAttachment %d: not shown: %v\n", i+1, err)
					continue
				}
				fmt.Fprintf(x.stdout, "\n%s\n", strings.Join(admin.AttachmentLines(i+1, a), "\n"))
			}
			return 0
		case "save": // plan 60 §5
			d, err := c.Document(ctx, args[1], nil)
			if err != nil {
				return fail(err)
			}
			if *number < 1 || *number > len(d.GetAttachments()) {
				return fail(fmt.Errorf("the document has %d attachments", len(d.GetAttachments())))
			}
			a, err := c.CheckAttachment(ctx, d, *number-1)
			if err != nil {
				return fail(err)
			}
			path, err := saveAttachment(*out, a)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(x.stdout, "Saved %s (SHA-256 %s).\n%s\n", path, a.GetFingerprint(), a.GetNotice())
			return 0
		case "accept", "withdraw":
			d, err := c.Document(ctx, args[1], nil)
			if err != nil {
				return fail(err)
			}
			withdraw := args[0] == "withdraw"
			switch {
			case withdraw:
				fmt.Fprintf(x.stderr, withdrawQuestion, cleanLines(d.GetTitle()))
				if !readYes(x) {
					return fail(errors.New("not withdrawn"))
				}
			case *hash != "":
				// A local admin (a script) gives the full hash: proof that it saw this version (plan 47 §3.4).
				if !strings.EqualFold(*hash, hex.EncodeToString(d.GetHash())) {
					return fail(fmt.Errorf("the hash is not the hash of the current version %d: %x", d.GetVersion(), d.GetHash()))
				}
			default:
				if err := showDocument(x, d, true); err != nil {
					return fail(err)
				}
				fmt.Fprintf(x.stderr, "\nAccept version %d of %q (hash %x)? Type yes: ", d.GetVersion(), cleanLines(d.GetTitle()), d.GetHash()[:8])
				if !readYes(x) {
					return fail(errors.New("not accepted (-hash <h> accepts without a question)"))
				}
			}
			if err := c.Consent(ctx, d.GetId(), d.GetHash(), withdraw); err != nil {
				return fail(err)
			}
			if withdraw {
				fmt.Fprintln(x.stdout, "Withdrawn.")
			} else {
				fmt.Fprintln(x.stdout, "Accepted. A restricted device renews its certificate in the next minutes.")
			}
			return 0
		}
		fmt.Fprint(x.stderr, consentUsage)
		return 2
	}
}

// consentState is the state of a document of the user in words.
func consentState(d *apiv1.WaitingDocument, now time.Time) string {
	switch {
	case d.GetAcceptedMs() > 0:
		return "accepted " + time.UnixMilli(d.GetAcceptedMs()).Local().Format(time.DateOnly)
	case d.GetRestricted():
		return "RESTRICTED: accept it"
	case d.GetDeadlineMs() > 0 && time.UnixMilli(d.GetDeadlineMs()).Before(now):
		return "accept it now"
	case d.GetDeadlineMs() > 0:
		return "accept before " + time.UnixMilli(d.GetDeadlineMs()).Local().Format(time.DateOnly)
	}
	return "not accepted (optional)"
}

// readYes reads one line and reports whether it is "yes".
func readYes(x cmdIO) bool {
	line, _ := readLine(x.stdin)
	return strings.TrimSpace(line) == "yes"
}

// readLine reads one line of at most 1 KiB.
func readLine(r io.Reader) (string, error) {
	defer asking()() // a question to a person (plan 67 B2)
	var b bytes.Buffer
	one := make([]byte, 1)
	for b.Len() < 1024 {
		n, err := r.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				break
			}
			b.WriteByte(one[0])
		}
		if err != nil {
			return b.String(), err
		}
	}
	return b.String(), nil
}

// showDocument prints the document: the title, the version and the text, in a pager on a terminal (less without the
// raw mode: it shows control characters as text). The state machine refuses control characters anyway (plan 47 §3.2).
func showDocument(x cmdIO, d *apiv1.Document, noPager bool) error {
	text := fmt.Sprintf("%s\n(version %d, hash %x)\n\n%s\n", cleanLines(d.GetTitle()), d.GetVersion(), d.GetHash(),
		cleanLines(d.GetText()))
	f, ok := x.stdout.(*os.File)
	if noPager || !ok || !isTerminal(f) {
		_, err := io.WriteString(x.stdout, text)
		return err
	}
	pager := os.Getenv("PAGER")
	if pager == "" || strings.ContainsAny(pager, " \t") {
		pager = "less"
	}
	path, err := exec.LookPath(pager)
	if err != nil {
		_, err := io.WriteString(x.stdout, text)
		return err
	}
	cmd := exec.Command(path)
	cmd.Env = append(os.Environ(), "LESS=", "LESSSECURE=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(text), f, x.stderr
	return cmd.Run()
}

// cleanLines is the text for a terminal (S-122): each line through textsafe.Clean (the lines and the tabs stay). The
// state machine refuses control characters, but a node can give a text with a matching hash of its own.
func cleanLines(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		parts := strings.Split(l, "\t")
		for j, p := range parts {
			parts[j] = textsafe.Clean(p)
		}
		lines[i] = strings.Join(parts, "\t")
	}
	return strings.Join(lines, "\n")
}

// isTerminal reports whether f is a character device (a terminal).
func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// documentNeedsText and mergeDocument are in internal/admin (MCP proposes documents too, plan 55 §7).
var (
	documentNeedsText = admin.DocumentNeedsText
	mergeDocument     = admin.MergeDocument
)

// documentTypes are the values of admin document put -type (its help and its completion).
var documentTypes = []string{"terms", "announcement", "guest", "privacy", "exit-notice", "debug-grant", "reporting",
	"carrier", "locked-settings", "role", "access-review", "break-glass", "device-approval", "backup-key"}

// orList is a list of values for a help text: "a, b or c".
func orList(vals []string) string {
	if len(vals) < 2 {
		return strings.Join(vals, "")
	}
	return strings.Join(vals[:len(vals)-1], ", ") + " or " + vals[len(vals)-1]
}

// adminDocumentPut is admin document put: a new document (no -id) or its next version.
func adminDocumentPut(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		id := fs.String("id", "", "the document (doc_…); empty: a new document")
		typ := fs.String("type", consent.TypeTerms, orList(documentTypes))
		title := fs.String("title", "", "the title (one line, at most 120 bytes)")
		file := fs.String("text-file", "", "a `file` with the text (plain text, at most 32 KiB; - for stdin)")
		target := fs.String("target", "network", "network, group:<name>, or role:<role> (the attestation of a role)")
		required := fs.Bool("required", false, "a missing acceptance restricts the devices after the grace period")
		grace := durationFlag(fs, "grace", consent.DefaultGrace, "the grace period (1 to 90 days)")
		valid := durationFlag(fs, "valid", 0, "an acceptance ends after this time (0: no end; at most 3 years, a grant 365 days); "+
			"access-review and backup-key: the period (30 to 365 days)")
		maxSession := durationFlag(fs, "max-session", 0, "debug-grant: the longest session of an admin (0: 2h; at most 24h)")
		scope := fs.String("scope", "", "debug-grant: the scopes, separated by commas (empty: state,network)")
		mcp := fs.Bool("mcp", false, "debug-grant and reporting: the queries of MCP sessions too")
		pause := durationFlag(fs, "pause", 0, "debug-grant: no session of an admin after the end by the user (0: 24h)")
		// Plan 65 §5 (question 556): release 0.53 on all server nodes.
		noSessionEnd := fs.Bool("no-session-end", false, "debug-grant: a session of an admin can have no end (until the "+
			"end of the grant; not the scope logs; critical)")
		noUserEnd := fs.Bool("no-user-end", false, "debug-grant: the user can not end a session of an admin, only "+
			"withdraw the grant (critical)")
		end := fs.String("end", "", "debug-grant and reporting: the `end` of the grant: a time from now (90d), a date "+
			"(2027-12-31) or a time in RFC 3339 (empty: -valid from the publication, else no end)")
		// Plan 65 §3.3: the reporting grant (release 0.53 on all server nodes).
		class := fs.String("class", "", "reporting: the `classes`, separated by commas: name[:identified|anonymous]"+
			"[:retention], for example health,services:anonymous:30d (health, services, peer-kinds, peers)")
		reportInterval := durationFlag(fs, "report-interval", 0, "reporting: the interval of the reports (0: 15m; 5m to 24h)")
		reportSize := fs.Uint("report-size", 0, "reporting: the largest report in `KiB` (0: 16; 4 to 64)")
		minGroup := fs.Uint("min-group", 0, "reporting: the minimum group size of the statistics, in users (0: 5; 2 to 1000)")
		viewers := fs.Bool("viewers", false, "reporting: the role viewer reads the statistics too")
		displayFor := durationFlag(fs, "display-for", 0, "announcement: show it for this time from now (0: no end of display)")
		var attach, attachLabel listFlag
		fs.Var(&attach, "attach", "announcement: an attachment `type=file`, ca-certificate=<file.pem> (one PEM certificate); "+
			"repeatable, at most 4")
		fs.Var(&attachLabel, "attach-label", "the `label` of the -attach at the same position (default: CA certificate)")
		noAttach := fs.Bool("no-attachments", false, "the next version has no attachments")
		return func() error {
			set := map[string]bool{}
			fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
			var cur *apiv1.Document
			if *id != "" { // S-115: the next version keeps the current values of the flags that are not set
				var err error
				if cur, err = st.c.Document(st.ctx, *id, nil); err != nil {
					return err
				}
			}
			grant := *typ == consent.TypeDebugGrant || (!set["type"] && cur.GetType() == consent.TypeDebugGrant)
			reporting := *typ == consent.TypeReporting || (!set["type"] && cur.GetType() == consent.TypeReporting)
			if fs.NArg() != 0 || (*title == "" && *id == "") {
				return errUsage
			}
			if *file == "" && cur == nil && documentNeedsText(*typ) {
				return fmt.Errorf("a document of the type %s needs its text: -text-file <file>", *typ)
			}
			var text []byte
			var err error
			switch *file {
			case "":
			case "-":
				text, err = io.ReadAll(io.LimitReader(x.stdin, consent.MaxText+1))
			default:
				text, err = os.ReadFile(*file)
			}
			if err != nil {
				return err
			}
			docID := *id
			if docID == "" {
				if docID, err = ids.New(ids.Document, time.Now()); err != nil {
					return err
				}
			}
			op := &raftv1.PutDocument{DocumentId: docID, Type: *typ, Title: *title, Text: string(text), Target: *target,
				Required: *required, GraceMs: grace.Milliseconds(), AcceptValidMs: valid.Milliseconds()}
			if *displayFor > 0 {
				op.DisplayUntilMs = time.Now().Add(*displayFor).UnixMilli()
			}
			for i, a := range attach {
				typ, path, ok := strings.Cut(a, "=")
				if !ok {
					return fmt.Errorf("-attach %q: type=file", a)
				}
				content, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				label := ""
				if i < len(attachLabel) {
					label = attachLabel[i]
				}
				att, err := admin.ReadAttachment(typ, content, label)
				if err != nil {
					return fmt.Errorf("-attach %s: %w", path, err)
				}
				op.Attachments = append(op.Attachments, att)
			}
			if *noAttach && len(attach) > 0 {
				return errors.New("-no-attachments and -attach")
			}
			if grant {
				op.DebugGrant = &signv1.DebugGrant{MaxSessionMs: maxSession.Milliseconds(), Scopes: splitList(*scope),
					Mcp: *mcp, PauseMs: pause.Milliseconds(), NoSessionEnd: *noSessionEnd, NoUserEnd: *noUserEnd}
				if *end != "" {
					t, err := devservice.ParseUntil(*end, time.Now())
					if err != nil {
						return fmt.Errorf("-end %q: a time from now (90d), a date (2027-12-31) or a time in RFC 3339", *end)
					}
					op.DebugGrant.EndMs = t.UnixMilli()
				}
			}
			if reporting {
				if *reportSize > consent.MaxReportBytes>>10 || *minGroup > consent.MaxMinGroup {
					return fmt.Errorf("-report-size is at most %d KiB, -min-group at most %d", consent.MaxReportBytes>>10,
						consent.MaxMinGroup)
				}
				classes, err := admin.ParseReportingClasses(*class)
				if err != nil {
					return fmt.Errorf("-class: %w", err)
				}
				op.Reporting = &signv1.ReportingGrant{Classes: classes, IntervalMs: reportInterval.Milliseconds(),
					MaxReportBytes: uint32(*reportSize) << 10, MinGroup: uint32(*minGroup), Viewers: *viewers, Mcp: *mcp}
				if *end != "" {
					t, err := devservice.ParseUntil(*end, time.Now())
					if err != nil {
						return fmt.Errorf("-end %q: a time from now (90d), a date (2027-12-31) or a time in RFC 3339", *end)
					}
					op.Reporting.EndMs = t.UnixMilli()
				}
			}
			if cur != nil {
				mergeDocument(op, cur, set)
			}
			fmt.Fprintf(x.stdout, "document %s\n", docID)
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(op)))
		}
	}
}

// adminDocumentRequire is admin document require [-grace <d>] <document> on|off.
func adminDocumentRequire(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		grace := durationFlag(fs, "grace", consent.DefaultGrace, "the grace period (1 to 90 days)")
		return func() error {
			if fs.NArg() != 2 || (fs.Arg(1) != "on" && fs.Arg(1) != "off") {
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetDocumentRequired{DocumentId: fs.Arg(0),
				Required: fs.Arg(1) == "on", GraceMs: grace.Milliseconds()})))
		}
	}
}

// adminDocumentRetire and adminDocumentEnforce: admin document retire|enforce <document>.
func adminDocumentRetire(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return adminDocumentOne(func(id string) *raftv1.Operation { return admin.Op(&raftv1.RetireDocument{DocumentId: id}) })
}

func adminDocumentEnforce(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return adminDocumentOne(func(id string) *raftv1.Operation { return admin.Op(&raftv1.EnforceDocument{DocumentId: id}) })
}

func adminDocumentOne(op func(string) *raftv1.Operation) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, op(fs.Arg(0))))
		}
	}
}

// adminConsentList is admin consent list: the documents with their counts.
func adminConsentList(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		retired := fs.Bool("retired", false, "also the retired documents")
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			ds, err := st.c.Documents(st.ctx, *retired)
			if err != nil {
				return err
			}
			if len(ds) == 0 {
				fmt.Fprintln(x.stdout, "No documents (magrathea admin document put).")
			}
			for _, s := range ds {
				d := s.GetDocument()
				req := "optional"
				if d.GetRequired() {
					req = "required, grace " + (time.Duration(d.GetGraceMs()) * time.Millisecond).String()
				}
				if d.GetRetiredMs() > 0 {
					req = "retired"
				}
				fmt.Fprintf(x.stdout, "%-30s %-12s v%d %s; %d accepted, %d waiting, %d restricted; %s\n", d.GetId(), d.GetType(),
					d.GetVersion(), req, s.GetAccepted(), s.GetWaiting(), s.GetRestrictedDevices(), cleanLines(d.GetTitle()))
			}
			return nil
		}
	}
}

// adminConsentShow is admin consent show [-version N] [-missing] <document>: who accepted, withdrew, and waits.
func adminConsentShow(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		version := fs.Uint("version", 0, "the version (0: the current one)")
		missing := fs.Bool("missing", false, "only the users who did not accept")
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			r, err := st.c.DocumentStatus(st.ctx, fs.Arg(0), uint32(*version))
			if err != nil {
				return err
			}
			d := r.GetDocument()
			fmt.Fprintf(x.stdout, "%s (%s, version %d, hash %x)\n", cleanLines(d.GetTitle()), d.GetType(), d.GetVersion(), d.GetHash())
			if !*missing {
				for _, rec := range r.GetRecords() {
					fmt.Fprintf(x.stdout, "  %s  %-8s %-20s v%d on %s\n", localTime(time.UnixMilli(rec.GetTimeMs())),
						rec.GetAction(), rec.GetLogin(), rec.GetVersion(), rec.GetDeviceName())
				}
			}
			for _, w := range r.GetWaiting() {
				state := "waiting until " + localTime(time.UnixMilli(w.GetDeadlineMs()))
				if w.GetDeadlineMs() == 0 {
					state = "waiting (optional)"
				}
				if w.GetRestricted() {
					state = "restricted"
				}
				fmt.Fprintf(x.stdout, "  %-29s %-20s %s\n", "not accepted", w.GetLogin(), state)
			}
			return nil
		}
	}
}

// adminConsentExport is admin consent export -format csv|json <document>: the records with the hashes, the signed
// acceptances and the device keys, so that a third party can check them (plan 47 §4.6).
func adminConsentExport(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		format := fs.String("format", "json", "csv or json")
		return func() error {
			if fs.NArg() != 1 || (*format != "csv" && *format != "json") {
				return errUsage
			}
			r, err := st.c.DocumentStatus(st.ctx, fs.Arg(0), 0)
			if err != nil {
				return err
			}
			if *format == "json" {
				b, err := protojson.MarshalOptions{Multiline: true}.Marshal(r)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(x.stdout, string(b))
				return err
			}
			return admin.ConsentCSV(x.stdout, r)
		}
	}
}

// deviceGrantCommand is show, accept or withdraw of a grant of this device (plan 47 §6.2, §6.3) through the agent
// socket: the agent checks the text and signs with the device key.
func deviceGrantCommand(x cmdIO, socket, sub, typ, hash string, noPager bool) int {
	fail := func(err error) int {
		fmt.Fprintf(x.stderr, "magrathea consent: %v\n", err)
		return exitCode(err)
	}
	if sub != "show" && sub != "accept" && sub != "withdraw" {
		fmt.Fprint(x.stderr, consentUsage)
		return 2
	}
	ctx, cancel := deadline(60 * time.Second)
	defer cancel()
	s, err := admin.DialSocket(ctx, frontendSocket(socket))
	if err != nil {
		return fail(socketErr(frontendSocket(socket), err))
	}
	if sub == "withdraw" { // S-225: the local copy by its type, without the list of a node
		fmt.Fprintf(x.stderr, "Withdraw the %s grant of this device? Its roles or locks end at once. Type yes: ", typ)
		if !readYes(x) {
			return fail(errors.New("not withdrawn"))
		}
		if _, err := s.SetGrant(ctx, typ, nil, false); err != nil {
			return fail(err)
		}
		fmt.Fprintln(x.stdout, "Withdrawn.")
		return 0
	}
	gs, err := s.ListGrants(ctx)
	if err != nil {
		return fail(err)
	}
	i := slices.IndexFunc(gs, func(g *localv1.LocalGrant) bool { return g.GetType() == typ })
	if i < 0 {
		if sub == "show" {
			fmt.Fprintf(x.stdout, "This device has no %s grant: the network has none, or the device has no roles or locks.\n", typ)
			return 0
		}
		return fail(fmt.Errorf("this device has no %s grant", typ))
	}
	g := gs[i]
	doc := &apiv1.Document{Id: g.GetDocumentId(), Title: g.GetTitle(), Text: g.GetText(), Version: g.GetVersion(), Hash: g.GetHash()}
	switch {
	case sub == "show":
		if len(g.GetHash()) == 0 {
			fmt.Fprintf(x.stdout, "This device has no roles or locks of the %s grant now; it can withdraw its acceptance.\n", typ)
			return 0
		}
		if err := showDocument(x, doc, noPager); err != nil {
			return fail(err)
		}
		if g.GetAcceptedMs() > 0 {
			fmt.Fprintln(x.stdout, "This device accepted this version.")
		} else {
			fmt.Fprintf(x.stdout, "This device did not accept this version (magrathea consent accept %s).\n", typ)
		}
		return 0
	case len(g.GetHash()) == 0:
		return fail(fmt.Errorf("this device has no roles or locks of the %s grant now", typ))
	case hash != "":
		if !strings.EqualFold(hash, hex.EncodeToString(g.GetHash())) {
			return fail(fmt.Errorf("the hash is not the hash of the current version of this device: %x", g.GetHash()))
		}
	default:
		if err := showDocument(x, doc, true); err != nil {
			return fail(err)
		}
		fmt.Fprintf(x.stderr, "\nAccept the %s grant of this device (hash %x)? Type yes: ", typ, g.GetHash()[:8])
		if !readYes(x) {
			return fail(errors.New("not accepted (-hash <h> accepts without a question)"))
		}
	}
	if _, err := s.SetGrant(ctx, g.GetDocumentId(), g.GetHash(), sub == "accept"); err != nil {
		return fail(err)
	}
	if sub == "accept" {
		fmt.Fprintln(x.stdout, "Accepted. The roles or the locks apply with the next configuration (some seconds).")
	} else {
		fmt.Fprintln(x.stdout, "Withdrawn.")
	}
	return 0
}

// saveAttachment writes the PEM of the checked attachment a into the file out (empty: the file name of the agent) and
// returns the path. admin.SaveAttachment has the checks of all frontends (S-448: no file without a certificate).
func saveAttachment(out string, a *localv1.CheckAttachmentResponse) (string, error) {
	path := out
	if path == "" {
		path = a.GetFileName()
	}
	return path, admin.SaveAttachment(path, a)
}

// debugGrantArgs are the arguments of `magrathea debug grant` for `magrathea consent <sub> <debug grant>`.
func debugGrantArgs(sub, hash string, noPager bool) []string {
	args := []string{sub}
	if hash != "" {
		args = append(args, "-hash", hash)
	}
	if noPager {
		args = append(args, "-no-pager")
	}
	return args
}
