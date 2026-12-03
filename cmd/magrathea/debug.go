//go:build !magrathea_agent

package main

// The debug mode (release 0.17, plans/29): `magrathea debug` on the device, `magrathea admin debug` for the
// debugger.

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

const debugUsage = `usage: magrathea debug [-socket <agent socket>] [on [-for 4h] [-scope state,network,logs,metrics] [-mcp] | off |
       status | mcp-always on|off | service on [-scope state|S|all] [-for D] | service off]

The debug mode of this device (release 0.17): a user with the role debugger can read the data of the scopes until
the end of the session. Never keys, tokens or traffic; no commands. Each query is in the audit log.
  on          turn on a debug session (default: 4 hours, all scopes; at most 7 days)
    -for D      the duration
    -scope S    the scopes, separated by commas: state, network, logs, metrics
    -mcp        the queries of MCP sessions (an AI tool of the debugger) too
  off         end the debug session
  status      the session and the queries of the debuggers (also without a command)
  mcp-always on|off
              the permanent consent for the queries of MCP sessions on this device
  service on|off
              the local consent for the debug sessions that an admin turns on (a service device of a profile
              that permits debug sessions); without it, this device answers only in a session of its user.
              Refused on a device of a user (its user turns on a session).
    -scope S    the scopes of the consent, separated by commas, or all (default: state)
    -for D      the end of the consent (default: no end; turn it off after the case)
`

// debugMain runs `magrathea debug` through the agent socket.
func debugMain(fs *flag.FlagSet, x cmdIO) func() int {
	socket := fs.String("socket", "", "agent socket `file` (default: the agent of magrathea up, else "+defaultSocket+")")
	return func() int {
		args := fs.Args()
		req := &localv1.SetDebugRequest{}
		change := true
		switch {
		case len(args) == 0 || len(args) == 1 && args[0] == "status":
			change = false
		case args[0] == "on":
			sub := flag.NewFlagSet("debug on", flag.ContinueOnError)
			sub.SetOutput(x.stderr)
			d := sub.Duration("for", 4*time.Hour, "the duration (at most 7 days)")
			scope := sub.String("scope", "state,network,logs,metrics", "the scopes, separated by commas")
			mcp := sub.Bool("mcp", false, "the queries of MCP sessions too")
			if err := sub.Parse(args[1:]); err != nil || sub.NArg() != 0 {
				fmt.Fprint(x.stderr, debugUsage)
				return 2
			}
			req.On, req.ForMs, req.Scopes, req.Mcp = true, d.Milliseconds(), splitList(*scope), *mcp
		case len(args) == 1 && args[0] == "off":
		case len(args) == 2 && args[0] == "mcp-always" && (args[1] == "on" || args[1] == "off"):
			req.McpAlways = args[1]
		case len(args) == 2 && args[0] == "service" && args[1] == "off":
			req.Service = "off"
		case len(args) >= 2 && args[0] == "service" && args[1] == "on":
			sub := flag.NewFlagSet("debug service on", flag.ContinueOnError)
			sub.SetOutput(x.stderr)
			d := sub.Duration("for", 0, "the end of the consent (0: no end)")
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
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		*socket = frontendSocket(*socket)
		s, err := admin.DialSocket(ctx, *socket)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea debug: agent socket %s: %v (is the agent running, and are you in its group?)\n", *socket, err)
			return 1
		}
		var st *localv1.GetDebugResponse
		if change {
			st, err = s.SetDebug(ctx, req)
		} else {
			st, err = s.Debug(ctx)
		}
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea debug: %v\n", err)
			return 1
		}
		debugText(x.stdout, st, time.Now())
		return 0
	}
}

// debugText prints the debug status of the device.
func debugText(out io.Writer, st *localv1.GetDebugResponse, now time.Time) {
	switch {
	case st.GetUntilMs() > 0:
		until := time.UnixMilli(st.GetUntilMs())
		mcp := "no"
		if st.GetMcp() {
			mcp = "yes"
		}
		fmt.Fprintf(out, "Debug session: on until %s (%s), scopes %s, MCP sessions: %s\n", until.Local().Format(time.DateTime),
			until.Sub(now).Round(time.Minute), strings.Join(st.GetScopes(), ", "), mcp)
	case st.GetServerUntilMs() > now.UnixMilli():
		fmt.Fprintf(out, "Debug session: on until %s (an admin turned it on: a service device)\n",
			time.UnixMilli(st.GetServerUntilMs()).Local().Format(time.DateTime))
	default:
		fmt.Fprintln(out, "Debug session: off")
	}
	if st.GetMcpAlways() {
		fmt.Fprintln(out, "MCP sessions: always permitted on this device (mcp-always on)")
	}
	if st.GetService() {
		fmt.Fprintln(out, serviceText(st, now))
	} else if st.GetServerUntilMs() > now.UnixMilli() && st.GetUntilMs() == 0 {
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
		fmt.Fprintf(out, "  %s  %-8s %s: %s\n", time.UnixMilli(q.GetTimeMs()).Local().Format(time.DateTime), q.GetScope(), who, result)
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
			time.UnixMilli(until).Local().Format(time.DateTime))
	default:
		return fmt.Sprintf("Sessions of an admin: permitted on this device (service on), %s, until %s", scopes,
			time.UnixMilli(until).Local().Format(time.DateTime))
	}
}

func debugCommand() *command {
	return &command{name: "debug", setup: debugMain, usage: debugUsage, subs: []*command{
		group("on"), group("off"), group("status"), group("mcp-always", group("on"), group("off")),
		group("service", group("on"), group("off")),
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
		}
		for _, r := range rows {
			mcp := ""
			if r.GetMcp() {
				mcp = ", MCP sessions permitted"
			}
			fmt.Fprintf(x.stdout, "%-24s until %s, scopes %s%s\n", r.GetDevice(),
				time.UnixMilli(r.GetUntilMs()).Local().Format(time.DateTime), strings.Join(r.GetScopes(), ","), mcp)
		}
		return nil
	}
}

// debugQuery is admin debug state|network|logs|metrics <device>.
func debugQuery(_, scope string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		level := fs.String("level", "info", "logs: the lowest level (debug, info, warn, error)")
		wait := fs.Duration("wait", 60*time.Second, "the time to wait for the answer of the device")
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
				return fmt.Errorf("the device refused the query: %s", ans.GetError())
			}
			fmt.Fprintf(x.stderr, "The data of %s (%s, %s): from the device, untrusted.\n", fs.Arg(0), scope,
				time.UnixMilli(ans.GetTimeMs()).Local().Format(time.DateTime))
			_, err = x.stdout.Write(ans.GetData())
			return err
		}
	}
}

// debugSession is admin debug session <device> on|off (a device of a profile with debug_permitted).
func debugSession(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	d := fs.Duration("for", 4*time.Hour, "the duration (at most 7 days)")
	scope := fs.String("scope", "state,network,logs,metrics", "the scopes, separated by commas")
	mcp := fs.Bool("mcp", false, "the queries of MCP sessions too")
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
