package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/gateway"
)

// gatewayCommand is magrathea gateway rules|check (release 0.41, plan 54 §3 and §4): the firewall of this host as a
// gateway or an exit node, on the host only.
func gatewayCommand() *command {
	c := group("gateway", leaf("rules", gatewayRulesMain), leaf("check", gatewayCheckMain))
	c.usage = "usage: magrathea gateway rules [-mode managed|protect] | gateway check\n" +
		"  rules  the nftables rules of Magrathea for the routes of this host (for the ruleset of the host admin)\n" +
		"  check  the firewall mode, the warnings, and the chains of other tables that drop forwarded traffic (root)\n"
	return c
}

func gatewayRulesMain(fs *flag.FlagSet, x cmdIO) func() int {
	agentDir := fs.String("agent-dir", defaultAgentDir, "the state `directory` of the agent (its routing.json)")
	mode := fs.String("mode", gateway.ModeManaged, "the `mode` of the rules: managed (all, with the NAT) or protect "+
		"(only the rules that protect)")
	return func() int {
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
		if b, err := os.ReadFile(*status); err == nil {
			var s gateway.Status
			if json.Unmarshal(b, &s) == nil {
				fmt.Fprintf(x.stdout, "Mode:     %s (%s)\n", s.Mode, s.Time.Local().Format(time.DateTime))
				w := strings.Join(s.Warnings, ", ")
				if w == "" {
					w = "none"
				}
				fmt.Fprintf(x.stdout, "Warnings: %s\n", w)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(x.stderr, "magrathea gateway check:", err)
		} else {
			fmt.Fprintln(x.stdout, "Mode:     no status (magrathea nebula does not run, or this host has no routes)")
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
