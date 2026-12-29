//go:build !magrathea_agent

package main

// The debug mode (release 0.17, plans/29): `magrathea debug` on the device, `magrathea admin debug` for the
// debugger.

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/consent"
	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/textsafe"
)

const debugUsage = `usage: magrathea debug [-socket <agent socket>] [on [-for 4h] [-scope state,network,logs,metrics] [-mcp] | off |
       status | mcp-always on|off | service on [-scope state|S|all] [-for D] | service off |
       grant [show [-no-pager] | accept [-hash <h>] | withdraw] | capture ...]

The debug mode of this device: a user with the role debugger can read the data of the scopes until
the end of the session. Never keys, tokens or traffic; no commands. Each query is in the audit log.
  on          turn on a debug session (default: 4 hours, all scopes; at most 7 days)
    -for D      the duration
    -scope S    the scopes, separated by commas: state (with the local networks that overlap a route),
                network (also the local networks and the DNS servers of the local network: they tell where
                the device is), logs (of the agent and of Nebula, with the addresses of the peers), metrics
    -mcp        the queries of MCP sessions (an AI tool of the debugger) too
  off         end the debug session, also a session that an admin started under the debug grant (then no admin
              can start a new one for the pause of the grant)
  status      the session and the queries of the debuggers (also without a command)
  mcp-always on|off
              the permanent consent for the queries of MCP sessions on this device
  service on|off
              the local consent for the debug sessions that an admin turns on (a service device of a profile
              that permits debug sessions); without it, this device answers only in a session of its user.
              Refused on a device of a user (its user turns on a session).
    -scope S    the scopes of the consent, separated by commas, or all (default: state)
    -for D      the end of the consent (default: no end; turn it off after the case)
  grant [show]
              the debug grant of the network for this device: the text with its limits, and whether this device
              accepted it. With the grant, an owner or an admin can start a debug session on this device without you,
              in its limits; this device shows each session, and you can end it at each time.
  grant accept [-hash <h>]
              accept the current version: the text first, then the question (-hash: the full hash of the version that
              you read, without a question). Needs your own password (polkit).
  grant withdraw
              withdraw the grant: this device answers no session of an admin from then on
  capture ... the local diagnostic capture: much more data than the debug mode, only in a file on this device
              that you export (magrathea debug capture -h)
`

// debugMain runs `magrathea debug` through the agent socket.
func debugMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", socketHelpUp)
	return func() int {
		args := fs.Args()
		if helpRequested(args) {
			return showHelp(fs, x.stdout)
		}
		if len(args) > 0 && args[0] == "grant" {
			return debugGrant(x, *socket, args[1:])
		}
		if len(args) > 0 && args[0] == "capture" { // plan 75
			return captureMain(x, *socket, args[1:])
		}
		req := &localv1.SetDebugRequest{}
		change, end := true, false
		switch {
		case len(args) == 0 || len(args) == 1 && args[0] == "status":
			change = false
		case args[0] == "on":
			sub := flag.NewFlagSet("debug on", flag.ContinueOnError)
			sub.SetOutput(x.stderr)
			d := durationFlag(sub, "for", 4*time.Hour, "the duration (at most 7 days)")
			scope := sub.String("scope", "state,network,logs,metrics", "the scopes, separated by commas")
			mcp := sub.Bool("mcp", false, "the queries of MCP sessions too")
			if err := sub.Parse(args[1:]); err != nil || sub.NArg() != 0 {
				fmt.Fprint(x.stderr, debugUsage)
				return 2
			}
			req.On, req.ForMs, req.Scopes, req.Mcp = true, d.Milliseconds(), splitList(*scope), *mcp
		case len(args) == 1 && args[0] == "off":
			end = true
		case len(args) == 2 && args[0] == "mcp-always" && (args[1] == "on" || args[1] == "off"):
			req.McpAlways = args[1]
		case len(args) == 2 && args[0] == "service" && args[1] == "off":
			req.Service = "off"
		case len(args) >= 2 && args[0] == "service" && args[1] == "on":
			sub := flag.NewFlagSet("debug service on", flag.ContinueOnError)
			sub.SetOutput(x.stderr)
			d := durationFlag(sub, "for", 0, "the end of the consent (0: no end)")
			scope := sub.String("scope", "state", "the scopes, separated by commas, or all")
			if err := sub.Parse(args[2:]); err != nil || sub.NArg() != 0 || *d < 0 {
				fmt.Fprint(x.stderr, debugUsage)
				return 2
			}
			req.Service, req.ForMs, req.Scopes = "on", d.Milliseconds(), splitList(*scope)
		default:
			fmt.Fprint(x.stderr, debugUsage)
			return 2
		}
		ctx, cancel := x.deadline(30 * time.Second)
		defer cancel()
		*socket = frontendSocket(*socket)
		s, err := admin.DialSocket(ctx, *socket)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea debug: %v\n", socketErr(*socket, err))
			return exitCode(err)
		}
		var st *localv1.GetDebugResponse
		switch {
		case end:
			st, err = s.EndDebug(ctx)
		case change:
			st, err = s.SetDebug(ctx, req)
		default:
			st, err = s.Debug(ctx)
		}
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea debug: %v\n", err)
			return exitCode(err)
		}
		debugText(x.stdout, st, time.Now())
		return 0
	}
}

// debugGrant is magrathea debug grant [show|accept|withdraw] (release 0.40, plan 47 §6.1).
func debugGrant(x cmdIO, socket string, args []string) int {
	fs := flag.NewFlagSet("debug grant", flag.ContinueOnError)
	fs.SetOutput(x.stderr)
	hash := fs.String("hash", "", "accept: the full hash of the version (hex), without a question")
	noPager := fs.Bool("no-pager", false, "show: print the text, no pager")
	sub := "show"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (sub != "show" && sub != "accept" && sub != "withdraw") {
		fmt.Fprint(x.stderr, debugUsage)
		return 2
	}
	fail := func(err error) int {
		fmt.Fprintf(x.stderr, "magrathea debug grant: %v\n", err)
		return exitCode(err)
	}
	ctx, cancel := x.deadline(60 * time.Second)
	defer cancel()
	s, err := admin.DialSocket(ctx, frontendSocket(socket))
	if err != nil {
		return fail(socketErr(frontendSocket(socket), err))
	}
	if sub == "withdraw" { // S-190: the grant of this device, without a node
		st, err := s.Debug(ctx)
		if err != nil {
			return fail(err)
		}
		g := st.GetGrant()
		if g == nil {
			return fail(errors.New("this device did not accept a debug grant"))
		}
		fmt.Fprintf(x.stderr, "Withdraw the debug grant %q? This device answers no session of an admin from then on. Type yes: ",
			cleanLines(g.GetTitle()))
		if !readYes(x) {
			return fail(errors.New("not withdrawn"))
		}
		st, err = s.SetGrant(ctx, g.GetDocumentId(), nil, false)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea debug grant: %v\n", err)
		}
		if st == nil {
			st, _ = s.Debug(ctx)
		}
		debugText(x.stdout, st, time.Now())
		if err != nil {
			return 1
		}
		return 0
	}
	all, err := s.ListGrants(ctx)
	if err != nil {
		return fail(err)
	}
	var gs []*localv1.LocalGrant // only the debug grant (ListGrants also has the grants of plan 47 §6.2, §6.3)
	for _, g := range all {
		if g.GetType() == "" || g.GetType() == consent.TypeDebugGrant {
			gs = append(gs, g)
		}
	}
	if len(gs) == 0 {
		if sub == "show" {
			fmt.Fprintln(x.stdout, "The network has no debug grant for this device: only you turn on a debug session (magrathea debug on).")
			return 0
		}
		return fail(errors.New("the network has no debug grant for this device"))
	}
	g := gs[0]
	doc := &apiv1.Document{Id: g.GetDocumentId(), Title: g.GetTitle(), Text: g.GetText(), Version: g.GetVersion(), Hash: g.GetHash()}
	switch sub {
	case "show":
		if err := showDocument(x, doc, *noPager); err != nil {
			return fail(err)
		}
		fmt.Fprintln(x.stdout, grantState(g, time.Now()))
		return 0
	default:
		if *hash != "" {
			if !strings.EqualFold(*hash, hex.EncodeToString(g.GetHash())) {
				return fail(fmt.Errorf("the hash is not the hash of the current version %d: %x", g.GetVersion(), g.GetHash()))
			}
		} else {
			if err := showDocument(x, doc, true); err != nil {
				return fail(err)
			}
			fmt.Fprintf(x.stderr, "\nAccept version %d of the debug grant %q (hash %x)? Type yes: ", g.GetVersion(),
				cleanLines(g.GetTitle()), g.GetHash()[:8])
			if !readYes(x) {
				return fail(errors.New("not accepted (-hash <h> accepts without a question)"))
			}
		}
	}
	st, err := s.SetGrant(ctx, g.GetDocumentId(), g.GetHash(), sub == "accept")
	if err != nil {
		return fail(err)
	}
	debugText(x.stdout, st, time.Now())
	return 0
}

// grantState is the acceptance of a debug grant in words.
func grantState(g *localv1.LocalGrant, now time.Time) string {
	switch {
	case g.GetAcceptedMs() == 0:
		return "This device did not accept this version (magrathea debug grant accept)."
	case g.GetEndMs() > 0 && g.GetEndMs() <= now.UnixMilli():
		return "The acceptance of this device ended at " + localTime(time.UnixMilli(g.GetEndMs())) + "."
	case g.GetEndMs() > 0:
		return "Accepted on this device at " + localTime(time.UnixMilli(g.GetAcceptedMs())) + ", until " +
			localTime(time.UnixMilli(g.GetEndMs())) + "."
	}
	return "Accepted on this device at " + localTime(time.UnixMilli(g.GetAcceptedMs())) + "."
}

// debugText prints the debug status of the device.
func debugText(out io.Writer, st *localv1.GetDebugResponse, now time.Time) {
	switch {
	case st.GetAdminUntilMs() > now.UnixMilli():
		end := devclient.EndByDebugOff
		if st.GetGrant().GetLimits().GetNoUserEnd() { // plan 65 §5
			end = devclient.EndByWithdrawal
		}
		until := "until " + devclient.DebugEnd(st.GetAdminUntilMs())
		if st.GetAdminUntilMs() == math.MaxInt64 {
			until = "without an end"
		}
		fmt.Fprintf(out, "Debug session: on %s, started by the admin %s under the debug grant%s\n", until,
			textsafe.Clean(st.GetAdmin()), end)
	case st.GetUntilMs() > 0:
		until := time.UnixMilli(st.GetUntilMs())
		mcp := "no"
		if st.GetMcp() {
			mcp = "yes"
		}
		fmt.Fprintf(out, "Debug session: on until %s (%s), scopes %s, MCP sessions: %s\n", localTime(until),
			remaining(until.Sub(now)), strings.Join(st.GetScopes(), ", "), mcp)
	case st.GetServerUntilMs() > now.UnixMilli() && st.GetGrant() == nil:
		fmt.Fprintf(out, "Debug session: on until %s (an admin turned it on: a service device)\n",
			localTime(time.UnixMilli(st.GetServerUntilMs())))
	default:
		fmt.Fprintln(out, "Debug session: off")
	}
	if g := st.GetGrant(); g != nil {
		l := g.GetLimits()
		mcp := "no MCP"
		if l.GetMcp() {
			mcp = "MCP permitted"
		}
		fmt.Fprintf(out, "Debug grant: %q version %d accepted; %s, scopes %s, %s\n", cleanLines(g.GetTitle()),
			g.GetVersion(), devclient.GrantLimitWords(l), strings.Join(l.GetScopes(), ", "), mcp)
		if g.GetEndMs() > 0 {
			fmt.Fprintf(out, "  the grant ends at %s\n", localTime(time.UnixMilli(g.GetEndMs())))
		}
	}
	if p := st.GetPauseUntilMs(); p > now.UnixMilli() {
		fmt.Fprintf(out, "Pause: no session of an admin until %s (you ended a session)\n",
			localTime(time.UnixMilli(p)))
	}
	if st.GetMcpAlways() {
		fmt.Fprintln(out, "MCP sessions: always permitted on this device (mcp-always on)")
	}
	if st.GetService() {
		fmt.Fprintln(out, serviceText(st, now))
	} else if st.GetServerUntilMs() > now.UnixMilli() && st.GetUntilMs() == 0 && st.GetAdminUntilMs() == 0 && st.GetGrant() == nil {
		fmt.Fprintln(out, "Sessions of an admin: not permitted on this device; it answers no query (magrathea debug service on)")
	}
	if len(st.GetQueries()) == 0 {
		return
	}
	fmt.Fprintln(out, "Queries (the newest first):")
	for _, q := range st.GetQueries() {
		who := q.GetDebugger()
		if q.GetOrigin() != "" {
			who += " through " + q.GetOrigin()
		}
		result := "answered"
		switch {
		case q.GetError() != "" && q.GetAnsweredMs() == 0:
			result = "not sent: " + q.GetError()
		case q.GetError() != "":
			result = "refused: " + q.GetError()
		}
		fmt.Fprintf(out, "  %s  %-8s %s: %s\n", localTime(time.UnixMilli(q.GetTimeMs())), q.GetScope(), who, result)
	}
}

// serviceText describes the consent for the sessions of an admin (S-37).
func serviceText(st *localv1.GetDebugResponse, now time.Time) string {
	scopes := "all scopes"
	if len(st.GetServiceScopes()) > 0 {
		scopes = "scopes " + strings.Join(st.GetServiceScopes(), ", ")
	}
	switch until := st.GetServiceUntilMs(); {
	case until == 0 && len(st.GetServiceScopes()) == 0:
		return "Sessions of an admin: permitted on this device (service on), all scopes, no end; a consent of an earlier " +
			"release: set it again with -scope and -for (magrathea debug service on -h)"
	case until == 0:
		return fmt.Sprintf("Sessions of an admin: permitted on this device (service on), %s, no end", scopes)
	case until <= now.UnixMilli():
		return fmt.Sprintf("Sessions of an admin: the consent ended at %s; this device answers no query of an admin session",
			localTime(time.UnixMilli(until)))
	default:
		return fmt.Sprintf("Sessions of an admin: permitted on this device (service on), %s, until %s", scopes,
			localTime(time.UnixMilli(until)))
	}
}

func debugCommand() *command {
	return &command{name: "debug", setup: debugMain, usage: debugUsage, subs: []*command{
		group("on"), group("off"), group("status"), group("mcp-always", group("on"), group("off")),
		group("service", group("on"), group("off")), group("grant", group("show"), group("accept"), group("withdraw")),
		group("capture", group("status"), group("start"), group("stop"), group("export"), group("delete"), group("show")),
	}}
}

// debugList is admin debug list.
func debugList(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func() error {
		if fs.NArg() != 0 {
			return errUsage
		}
		rows, err := st.c.DebugSessions(st.ctx)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			fmt.Fprintln(x.stdout, "No device has an open debug session.")
			return nil
		}
		t := newTable(x.stdout, "DEVICE", "UNTIL", "SCOPES", "MCP")
		for _, r := range rows {
			mcp := "no"
			if r.GetMcp() {
				mcp = "permitted"
			}
			t.row(r.GetDevice(), debugUntilText(r.GetUntilMs()), strings.Join(r.GetScopes(), ","), mcp)
		}
		t.flush()
		return nil
	}
}

// debugQuery is admin debug state|network|logs|metrics <device>.
func debugQuery(_, scope string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		level := fs.String("level", "info", "logs: the lowest level (debug, info, warn, error)")
		wait := durationFlag(fs, "wait", 60*time.Second, "the time to wait for the answer of the device")
		return func() error {
			if fs.NArg() != 1 {
				return errUsage
			}
			lvl := ""
			if scope == "logs" {
				lvl = *level
			}
			ans, err := st.c.DebugQuery(st.ctx, fs.Arg(0), scope, lvl, "", *wait)
			if err != nil {
				return err
			}
			if ans.GetError() != "" {
				return debugRefusal(ans.GetError())
			}
			fmt.Fprintf(x.stderr, "The data of %s (%s, %s): from the device, untrusted.\n", fs.Arg(0), scope,
				localTime(time.UnixMilli(ans.GetTimeMs())))
			f, ok := x.stdout.(*os.File)
			return writeDebugData(x.stdout, ans.GetData(), ok && isTerminal(f))
		}
	}
}

// debugSession is admin debug session <device> on|off (a device of a profile with debug_permitted).
func debugSession(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	d := durationFlag(fs, "for", 4*time.Hour, "the duration (at most 7 days)")
	scope := fs.String("scope", "state,network,logs,metrics", "the scopes, separated by commas")
	mcp := fs.Bool("mcp", false, "the queries of MCP sessions too")
	noEnd := fs.Bool("no-end", false, "a session without an end, until the end of the debug grant (only under a grant "+
		"with -no-session-end; not the scope logs)")
	return func() error {
		if fs.NArg() != 2 || (fs.Arg(1) != "on" && fs.Arg(1) != "off") {
			return errUsage
		}
		dev, err := st.c.Device(st.ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		var until time.Time
		var scopes []string
		if fs.Arg(1) == "on" {
			until, scopes = time.Now().Add(*d), splitList(*scope)
			if *noEnd { // plan 65 §5
				until = time.UnixMilli(math.MaxInt64)
			}
		}
		return appliedTo(x.stdout)(st.c.SetDebugSession(st.ctx, dev.GetId(), until, scopes, *mcp && fs.Arg(1) == "on"))
	}
}

// debugAllowed is admin debug allowed on|off.
// devicePresence is admin device presence on|off: the view of the connected devices (release 0.19, plan 33).
func devicePresence(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func() error {
		if fs.NArg() != 1 || (fs.Arg(0) != "on" && fs.Arg(0) != "off") {
			return errUsage
		}
		return appliedTo(x.stdout)(st.c.SetPresence(st.ctx, fs.Arg(0) == "on"))
	}
}

func debugAllowed(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func() error {
		if fs.NArg() != 1 || (fs.Arg(0) != "on" && fs.Arg(0) != "off") {
			return errUsage
		}
		return appliedTo(x.stdout)(st.c.SetDebugAllowed(st.ctx, fs.Arg(0) == "on"))
	}
}

// debugRefusal is the error of a query that the device refused. The text comes from the device (S-318).
func debugRefusal(text string) error {
	return fmt.Errorf("the device refused the query: %s", textsafe.Clean(text))
}

// writeDebugData writes the data of a device. To a terminal each line is cleaned, so that the device can not send
// escape sequences to the terminal of the debugger (S-318); a file or a pipe gets the data unchanged.
func writeDebugData(w io.Writer, data []byte, tty bool) error {
	if tty {
		data = []byte(textsafe.CleanLines(string(data)))
	}
	_, err := w.Write(data)
	return err
}

// debugUntilText is the end of a debug session: "no end" for a session without an end (plan 65 §5), else the local time.
func debugUntilText(ms int64) string {
	if ms == math.MaxInt64 {
		return "no end"
	}
	return localTime(time.UnixMilli(ms))
}
