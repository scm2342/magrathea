package main

// admin topology and admin path (release 0.25, plan 34, level 2).

import (
	"flag"
	"fmt"
	"strconv"
	"strings"
	"time"

	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
	"github.com/scm2342/magrathea/internal/topology"
)

// adminTopology prints the intended topology.
func adminTopology(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			ctx, c, out := st.ctx, st.c, x.stdout
			nodes, err := c.Nodes(ctx)
			if err != nil {
				return err
			}
			hosts, err := c.Hosts(ctx)
			if err != nil {
				return err
			}
			groups, err := c.Groups(ctx)
			if err != nil {
				return err
			}
			routes, err := c.Routes(ctx)
			if err != nil {
				return err
			}
			exits, err := c.ExitNodes(ctx)
			if err != nil {
				return err
			}
			m := topology.Build(nodes, hosts, groups, routes, exits)
			fmt.Fprintln(out, "Server nodes:")
			for _, n := range m.Nodes {
				role := "non-voter"
				if n.Voter {
					role = "voter"
				}
				if n.Leader {
					role += ", leader"
				}
				if n.Relay {
					role += ", relay"
				}
				fmt.Fprintf(out, "  %-20s %-15s %s\n", n.Name, n.IP4, role)
			}
			fmt.Fprintln(out, "Groups:")
			for _, g := range m.Groups {
				line := strings.Join(g.Devices, ", ")
				if len(g.Nodes) > 0 {
					line += " (server nodes: " + strings.Join(g.Nodes, ", ") + ")"
				}
				fmt.Fprintf(out, "  %-20s %s\n", g.Name, line)
			}
			if len(m.Ungrouped) > 0 {
				fmt.Fprintf(out, "  %-20s %s\n", "(no group)", strings.Join(m.Ungrouped, ", "))
			}
			for _, gw := range m.Gateways {
				fmt.Fprintf(out, "Gateway:      %s for %s (%s)\n", gw.Host, gw.Route, strings.Join(gw.Networks, " "))
			}
			if len(m.Exits) > 0 {
				fmt.Fprintf(out, "Exit nodes:   %s\n", strings.Join(m.Exits, ", "))
			}
			for _, w := range m.Warnings {
				fmt.Fprintf(out, "Warning:      %s\n", w)
			}
			return nil
		}
	}
}

// adminPath explains whether a host reaches another one (the analyze tool of plans/11).
func adminPath(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			args := fs.Args()
			if len(args) < 2 || len(args) > 3 {
				return errUsage
			}
			proto, port := "icmp", uint64(0)
			if len(args) == 3 {
				p, ps, ok := strings.Cut(args[2], "/")
				proto = p
				if ok {
					var err error
					if port, err = strconv.ParseUint(ps, 10, 16); err != nil {
						return fmt.Errorf("the port %q", ps)
					}
				}
			}
			r, err := st.c.Explain(st.ctx, args[0], args[1], proto, uint32(port))
			if err != nil {
				return err
			}
			out := x.stdout
			verdict := "not permitted"
			if r.GetAllowed() {
				verdict = "permitted"
			}
			fmt.Fprintf(out, "%s: %s (%s; policy revision %d)\n", strings.Join(args, " "), verdict, r.GetReason(),
				r.GetRevision())
			for _, l := range r.GetPolicyLines() {
				fmt.Fprintf(out, "  policy line %d: %s\n", l.GetLine(), l.GetText())
			}
			for _, l := range r.GetInboundRules() {
				fmt.Fprintf(out, "  inbound rule of %s: %s\n", args[1], l)
			}
			return nil
		}
	}
}

// adminPaths lists the live paths (plan 34, level 3).
func adminPaths(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			r, err := st.c.Paths(st.ctx)
			if err != nil {
				return err
			}
			out := x.stdout
			history := "only the current paths"
			if r.GetHistoryMs() > 0 {
				history = (time.Duration(r.GetHistoryMs()) * time.Millisecond).String()
			}
			fmt.Fprintf(out, "The reports of the devices: %s; history: %s\n", map[bool]string{true: "on", false: "off"}[r.GetReports()],
				history)
			now := time.Now()
			for _, p := range r.GetPaths() {
				fmt.Fprintln(out, "  "+admin.LivePathText(p, now))
			}
			return nil
		}
	}
}

// adminPathReports sets the reports of the devices and the history (ADR-0056).
func adminPathReports(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		history := fs.Duration("history", 0, "keep the paths for this time (0: only the current paths; at most 168h)")
		return func() error {
			if fs.NArg() != 1 || (fs.Arg(0) != "on" && fs.Arg(0) != "off") {
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetPathReports{On: fs.Arg(0) == "on",
				HistoryMs: history.Milliseconds()})))
		}
	}
}
