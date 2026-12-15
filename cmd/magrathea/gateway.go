package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/gateway"
	"github.com/scm2342/magrathea/internal/syscmd"
)

// pfSystem reports whether this system has pf and no keeper of the firewall (OpenBSD and FreeBSD, plan 57 step e).
func pfSystem() bool { return runtime.GOOS == "openbsd" || runtime.GOOS == "freebsd" }

// rulesFormat is the default format of magrathea gateway rules: pf on OpenBSD and FreeBSD, else nft.
func rulesFormat() string {
	if pfSystem() {
		return "pf"
	}
	return "nft"
}

// natInterface is the default interface of the NAT of the pf rules: the interface of the default route (FreeBSD has
// no group egress), else the group egress of OpenBSD.
func natInterface() string {
	if runtime.GOOS != "freebsd" {
		return "egress"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd, err := syscmd.Command(ctx, "route", "-n", "get", "default")
	if err != nil {
		return "egress"
	}
	out, err := cmd.Output()
	if err != nil {
		return "egress"
	}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && k == "interface" {
			return strings.TrimSpace(v)
		}
	}
	return "egress"
}

// gatewayCommand is magrathea gateway rules|check (release 0.41, plan 54 §3 and §4): the firewall of this host as a
// gateway or an exit node, on the host only.
func gatewayCommand() *command {
	c := group("gateway", leaf("rules", gatewayRulesMain), leaf("check", gatewayCheckMain),
		leaf("release", gatewayReleaseMain))
	c.usage = "usage: magrathea gateway rules [-mode managed|protect] [-format nft|pf] | gateway check | gateway release " +
		"[-runtime-dir <dir>]\n" +
		"  rules    the nftables or pf rules of Magrathea for the routes of this host (for the ruleset of the host admin)\n" +
		"  check    the firewall mode, the warnings, and the chains of other tables that drop forwarded traffic (root)\n" +
		"  release  remove the kill switch, the rules of the full tunnel and the forwarding of Magrathea after\n" +
		"           magrathea nebula stopped (root; the removal of the packages and magrathea uninstall run it)\n"
	return c
}

// gatewayReleaseMain is magrathea gateway release (S-264, SR-2026-12-12): the state of the host that the keeper of a
// stopped magrathea nebula left.
func gatewayReleaseMain(fs *flag.FlagSet, x cmdIO) func() int {
	dir := fs.String("runtime-dir", filepath.Dir(defaultNebulaSocket), "the runtime `directory` of magrathea nebula "+
		"(its marker and status files; a server node: /run/magrathea-server)")
	return func() int {
		if fs.NArg() != 0 {
			fmt.Fprintln(x.stderr, "usage: magrathea gateway release [-runtime-dir <dir>]")
			return 2
		}
		if pfSystem() {
			fmt.Fprintln(x.stdout, "Nothing to release: Magrathea changes no pf rules and no forwarding on this system.")
			return 0
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := gateway.Release(ctx, gateway.Host{}, filepath.Join(*dir, gateway.MarkerFile),
			filepath.Join(*dir, gateway.StatusFile)); err != nil {
			fmt.Fprintln(x.stderr, "magrathea gateway release:", err, "(root is necessary)")
			return 1
		}
		fmt.Fprintln(x.stdout, "Released: no table, no rules of a full tunnel and no forwarding of Magrathea on this host.")
		return 0
	}
}

func gatewayRulesMain(fs *flag.FlagSet, x cmdIO) func() int {
	agentDir := fs.String("agent-dir", defaultAgentDir, "the state `directory` of the agent (its routing.json)")
	mode := fs.String("mode", gateway.ModeManaged, "the `mode` of the rules: managed (all, with the NAT) or protect "+
		"(only the rules that protect)")
	format := fs.String("format", rulesFormat(), "the `format` of the rules: nft (Linux) or pf (OpenBSD, FreeBSD)")
	natIf := fs.String("nat-interface", "", "pf: the `interface` or interface group of the NAT (default: egress on "+
		"OpenBSD, the interface of the default route on FreeBSD)")
	return func() int {
		if *format != "nft" && *format != "pf" {
			fmt.Fprintf(x.stderr, "magrathea gateway rules: the format %q is not nft or pf\n", *format)
			return 2
		}
		b, err := os.ReadFile(filepath.Join(*agentDir, "current", gateway.FileName))
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea gateway rules: %v (this host is not a gateway or an exit node, or try sudo)\n", err)
			return 1
		}
		f, err := gateway.Parse(b)
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea gateway rules:", err)
			return 1
		}
		if len(f.Routes) == 0 && !f.Exit && (f.FullTunnel == nil || !f.FullTunnel.KillSwitch) {
			fmt.Fprintln(x.stderr, "magrathea gateway rules: this host is not a gateway or an exit node, and has no kill "+
				"switch (no rules)")
			return 1
		}
		if *format == "pf" {
			if *natIf == "" {
				*natIf = natInterface()
			}
			s, err := f.PF(*mode, *natIf)
			if err != nil {
				fmt.Fprintln(x.stderr, "magrathea gateway rules:", err)
				return 1
			}
			fmt.Fprint(x.stdout, s)
			return 0
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s, err := gateway.Rules(ctx, f, *mode)
		if err != nil {
			fmt.Fprintln(x.stderr, "magrathea gateway rules:", err)
			return 1
		}
		fmt.Fprint(x.stdout, s)
		return 0
	}
}

func gatewayCheckMain(fs *flag.FlagSet, x cmdIO) func() int {
	status := fs.String("status", filepath.Join(filepath.Dir(defaultNebulaSocket), gateway.StatusFile),
		"the status `file` of magrathea nebula")
	return func() int {
		if s, current, err := gateway.ReadStatus(*status, time.Now()); err == nil && !current {
			// S-274: the file stays after a stop; an old one is not the current state.
			fmt.Fprintf(x.stdout, "Mode:     no current status (magrathea nebula does not run since %s; the last mode "+
				"was %s)\n", s.Time.Local().Format(time.DateTime), s.Mode)
		} else if err == nil {
			fmt.Fprintf(x.stdout, "Mode:     %s (%s)\n", s.Mode, s.Time.Local().Format(time.DateTime))
			w := strings.Join(s.Warnings, ", ")
			if w == "" {
				w = "none"
			}
			fmt.Fprintf(x.stdout, "Warnings: %s\n", w)
		} else if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(x.stderr, "magrathea gateway check:", err)
		} else {
			fmt.Fprintln(x.stdout, "Mode:     no status (magrathea nebula does not run, or this host has no routes)")
		}
		if pfSystem() {
			fmt.Fprintln(x.stdout, "Magrathea does not read the pf rules of this host: compare them with magrathea gateway "+
				"rules -format pf.")
			return 0
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		drops, err := gateway.Check(ctx)
		if err != nil {
			fmt.Fprintf(x.stderr, "magrathea gateway check: the ruleset: %v (run it as root)\n", err)
			return 1
		}
		if len(drops) == 0 {
			fmt.Fprintln(x.stdout, "No chain of another table drops on the hook forward.")
			return 0
		}
		fmt.Fprintln(x.stdout, "These chains of other tables can drop the forwarded traffic:")
		for _, d := range drops {
			fmt.Fprintln(x.stdout, "  "+d)
		}
		return 0
	}
}
