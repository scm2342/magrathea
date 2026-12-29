//go:build !magrathea_agent

package main

// admin topology and admin path (release 0.25, plan 34, level 2).

import (
	"context"
	"flag"
	"fmt"
	"io"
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
			out := x.stdout
			m, err := topologyMap(st.ctx, st.c)
			if err != nil {
				return err
			}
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
			for _, k := range m.Services {
				fmt.Fprintf(out, "Service:      %s (Kubernetes cluster %s: %s)\n", k.Host, k.Cluster, k.Service)
			}
			for _, w := range m.Workloads { // plan 73
				fmt.Fprintf(out, "Workload:     %s (%d instances: %s)\n", w.Class, len(w.Instances), strings.Join(w.Instances, ", "))
			}
			for _, ds := range m.DeviceServices { // plan 61 §10
				fmt.Fprintf(out, "Service:      %s (service %s of %s, %s; %s; groups %s)\n", ds.Name, ds.Service, ds.Host,
					ds.State, ds.IP4, strings.Join(ds.Groups, ","))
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

// topologyMap reads the intended topology (the read APIs of the admin roles, as the web GUI).
func topologyMap(ctx context.Context, c *admin.Client) (*topology.Map, error) {
	nodes, err := c.Nodes(ctx)
	if err != nil {
		return nil, err
	}
	hosts, err := c.Hosts(ctx)
	if err != nil {
		return nil, err
	}
	groups, err := c.Groups(ctx)
	if err != nil {
		return nil, err
	}
	routes, err := c.Routes(ctx)
	if err != nil {
		return nil, err
	}
	exits, err := c.ExitNodes(ctx)
	if err != nil {
		return nil, err
	}
	v, err := c.DeviceServices(ctx, false) // plan 61 §10
	if _, err = admin.ServiceIdentitiesOf(v, err, ""); err != nil {
		return nil, err
	}
	m := topology.Build(nodes, hosts, groups, routes, exits)
	m.AddDeviceServices(v)
	return m, nil
}

// adminPaths lists the live paths (plan 34, level 3), or writes them as a graph for Graphviz (level 4).
func adminPaths(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		dot := fs.Bool("dot", false, "write the graph for Graphviz (for example: | dot -Tsvg > paths.svg)")
		host := fs.String("host", "", "only the paths of this host (at one end, or as the relay)")
		group := fs.String("group", "", `only the paths of the hosts of this group ("(no group)": the devices without a group)`)
		return func() error {
			if fs.NArg() != 0 {
				return errUsage
			}
			r, err := st.c.Paths(st.ctx)
			if err != nil {
				return err
			}
			var m *topology.Map
			if *dot || *group != "" { // the server nodes and the groups
				if m, err = topologyMap(st.ctx, st.c); err != nil {
					return err
				}
			}
			now := time.Now()
			paths := topology.FilterPaths(r.GetPaths(), m, topology.Filter{Host: *host, Group: *group})
			out := x.stdout
			if *dot {
				_, err := io.WriteString(out, topology.Live(paths, m, now).DOT())
				return err
			}
			history := "only the current paths"
			if r.GetHistoryMs() > 0 {
				history = (time.Duration(r.GetHistoryMs()) * time.Millisecond).String()
			}
			fmt.Fprintf(out, "The reports of the devices: %s; history: %s\n", map[bool]string{true: "on", false: "off"}[r.GetReports()],
				history)
			for _, p := range paths {
				fmt.Fprintln(out, "  "+admin.LivePathText(p, now))
			}
			return nil
		}
	}
}

// adminPathReports sets the reports of the devices and the history (ADR-0056).
func adminPathReports(noun, verb string) func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
		history := durationFlag(fs, "history", 0, "keep the paths for this time (0: only the current paths; at most 168h)")
		return func() error {
			if fs.NArg() != 1 || (fs.Arg(0) != "on" && fs.Arg(0) != "off") {
				return errUsage
			}
			return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetPathReports{On: fs.Arg(0) == "on",
				HistoryMs: history.Milliseconds()})))
		}
	}
}
