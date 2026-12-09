package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"github.com/scm2342/magrathea/internal/devclient"
	"strings"
	"time"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
	"github.com/scm2342/magrathea/internal/settings"
)

const settingsUsage = `usage: magrathea settings [-socket <agent socket>] [-yes] [command]

The client settings of this device (plans/24): the value, the override rule of the admin (simple: you can change
it; advanced: only in the advanced mode; locked: no change), and where the value comes from.
  settings                     show them
  settings set <key> <value>   your value (a list: separated by commas)
  settings reset [<key>]       remove your value (without a key: all your values)
  settings advanced on|off     the advanced mode (on: after a warning; -yes confirms it)
`

const advancedWarning = `Warning: in the advanced mode, you can change settings that the admin marked as advanced (DNS, routes,
MTU, the kill switch). A wrong value can stop the network of this device. The admin sees that this device has
custom settings. "magrathea settings reset" removes your values.`

func settingsMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdin := x.stdin
	stdout := x.stdout
	stderr := x.stderr
	socket := fs.String("socket", "", "agent socket `file` (default: the agent of magrathea up, else "+defaultSocket+")")
	yes := fs.Bool("yes", false, "confirm the warning of the advanced mode")
	return func() int {
		rest := fs.Args()
		if helpRequested(rest) {
			return showHelp(fs, stdout)
		}
		usage := func() int { fmt.Fprint(stderr, settingsUsage); return 2 }
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		*socket = frontendSocket(*socket)
		s, err := devclient.DialSocket(ctx, *socket)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea settings: agent socket %s: %v (is the agent running, and are you in its group?)\n", *socket, err)
			return 1
		}
		var out *localv1.GetSettingsResponse
		switch {
		case len(rest) == 0:
			out, err = s.Settings(ctx)
		case rest[0] == "set" && len(rest) == 3:
			d := settings.Lookup(rest[1])
			if d == nil {
				fmt.Fprintf(stderr, "magrathea settings: unknown setting %s\n", rest[1])
				return 1
			}
			out, err = s.SetOverride(ctx, rest[1], d.Parse(rest[2]), false)
		case rest[0] == "reset" && len(rest) <= 2:
			if len(rest) == 2 {
				out, err = s.SetOverride(ctx, rest[1], "", false)
			} else {
				out, err = s.SetOverride(ctx, "", "", true)
			}
		case rest[0] == "advanced" && len(rest) == 2 && (rest[1] == "on" || rest[1] == "off"):
			on := rest[1] == "on"
			if on && !*yes {
				fmt.Fprintln(stdout, advancedWarning)
				fmt.Fprint(stdout, "Turn on the advanced mode? [y/N] ")
				line, _ := bufio.NewReader(stdin).ReadString('\n')
				if strings.TrimSpace(strings.ToLower(line)) != "y" {
					fmt.Fprintln(stdout, "Not confirmed; nothing changed.")
					return 1
				}
			}
			out, err = s.SetAdvanced(ctx, on, on)
		default:
			return usage()
		}
		if err != nil {
			fmt.Fprintf(stderr, "magrathea settings: %v\n", err)
			return 1
		}
		mode := "off"
		if out.GetAdvanced() {
			mode = "on"
		}
		fmt.Fprintf(stdout, "Advanced mode: %s\n", mode)
		for _, l := range out.GetSettings() {
			line := fmt.Sprintf("  %-26s %-30s %-9s from %s", l.GetKey(), l.GetValue(), l.GetRule(), l.GetSource())
			if l.GetOverride() != "" && !l.GetApplies() {
				line += "  (your value " + l.GetOverride() + " is not in use: " + l.GetRule() + ")"
			}
			fmt.Fprintln(stdout, line)
		}
		return 0
	}
}

// settingsCommand is `magrathea settings`; its function handles the words (the subcommands are for the completion
// and the check of the first word).
func settingsCommand() *command {
	return &command{name: "settings", setup: settingsMain, usage: settingsUsage, subs: []*command{
		group("set"), group("reset"), group("advanced", group("on"), group("off")),
	}}
}
