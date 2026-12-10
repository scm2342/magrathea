package main

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/gateway"

	localv1 "github.com/scm2342/magrathea/gen/magrathea/local/v1"
)

const exitUsage = `usage: magrathea exit [-socket <agent socket>] [use <name>|off|default]

Without a command: the exit node offer of this device and the exit node in use.
  use <name>   send the internet traffic of this device through this exit node
  use off      no exit node (not possible when the admin set the mode required)
  use default  the default of the mode: none for optional, the first exit node for default-on and required
`

// exitMain runs `magrathea exit` through the agent socket: the selection is stored on the device (question 104).
func exitMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout := x.stdout
	stderr := x.stderr
	socket := fs.String("socket", "", socketHelpUp)
	return func() int {
		rest := fs.Args()
		if helpRequested(rest) {
			return showHelp(fs, stdout)
		}
		if len(rest) != 0 && (len(rest) != 2 || rest[0] != "use" || strings.HasPrefix(rest[1], "-")) {
			fmt.Fprint(stderr, exitUsage)
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		*socket = frontendSocket(*socket)
		s, err := devclient.DialSocket(ctx, *socket)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea exit: agent socket %s: %v (is the agent running, and are you in its group?)\n", *socket, err)
			return 1
		}
		var e *localv1.LocalExit
		if len(rest) == 2 {
			e, err = s.SetExit(ctx, rest[1])
		} else {
			var st *localv1.GetStatusResponse
			if st, err = s.Status(ctx); err == nil {
				e = st.GetExit()
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "magrathea exit: %v\n", err)
			return 1
		}
		for _, l := range exitLines(e) {
			fmt.Fprintln(stdout, l)
		}
		return 0
	}
}

// killSwitchText is the kill switch in the status; with the firewall mode off Magrathea does not enforce it (S-248).
func killSwitchText(on bool, firewallMode string) string {
	switch {
	case !on:
		return ""
	case firewallMode == gateway.ModeOff:
		return "kill switch not enforced by Magrathea (firewall mode off: the host admin enforces it)"
	}
	return "kill switch on"
}

// exitLines describes the exit node of the device (also `magrathea status`).
func exitLines(e *localv1.LocalExit) []string {
	if e.GetMode() == "" || e.GetMode() == "off" && len(e.GetExitNodes()) == 0 {
		line := "Exit node:   none"
		if e.GetReason() != "" {
			line += " (" + e.GetReason() + ")"
		}
		return []string{line}
	}
	active := "none"
	if e.GetActive() != "" {
		active = e.GetActive()
	} else if e.GetReason() != "" {
		active += " (" + e.GetReason() + ")"
	}
	sel := e.GetSelection()
	if sel == "" {
		sel = "default"
	}
	opts := []string{"mode " + e.GetMode(), "selection " + sel}
	if k := killSwitchText(e.GetKillSwitch(), e.GetFirewallMode()); k != "" {
		opts = append(opts, k)
	}
	if e.GetBlockLocalNetwork() {
		opts = append(opts, "local network through the exit node")
	}
	return []string{
		"Exit node:   " + active,
		"             offered: " + strings.Join(e.GetExitNodes(), ", ") + "; " + strings.Join(opts, ", "),
	}
}

// exitCommand is `magrathea exit`; its function handles the words (the subcommands are for the completion and the
// check of the first word).
func exitCommand() *command {
	return &command{name: "exit", setup: exitMain, usage: exitUsage, subs: []*command{
		group("use", group("off"), group("default")),
	}}
}
