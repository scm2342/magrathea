package main

// magrathea tunnel close (release 0.28, plan 36 §6): close a tunnel of this device, so that the next packet builds it
// again (for example to leave a relay when a direct path is possible now).

import (
	"context"
	"flag"
	"fmt"
	"github.com/scm2342/magrathea/internal/devclient"
	"strings"
	"time"
)

const tunnelUsage = `usage: magrathea tunnel close [-socket <agent socket>] <peer> | -all

Close a tunnel of this device; Nebula builds it again at the next packet, with a new choice of the path (direct or
through a relay; magrathea status -peers shows it). It needs root, the user of the agent, or the settings group.
  <peer>  the name of the device (laptop or laptop.alice), of a server node, or its overlay address
  -all    all tunnels, but not the ones to the server nodes (not a restart of Nebula)
`

func tunnelMain(fs *flag.FlagSet, x cmdIO) func() int {
	stdout, stderr := x.stdout, x.stderr
	socket := fs.String("socket", "", "agent socket `file` (default: the agent of magrathea up, else "+defaultSocket+")")
	all := fs.Bool("all", false, "all tunnels but the ones to the server nodes")
	return func() int {
		usage := func() int { fmt.Fprint(stderr, tunnelUsage); return 2 }
		rest := fs.Args()
		if helpRequested(rest) {
			return showHelp(fs, stdout)
		}
		fs.Usage = func() {} // the re-parse below prints its own usage
		if len(rest) == 0 || rest[0] != "close" {
			return usage()
		}
		// The flags after "close", and after the peer.
		if fs.Parse(rest[1:]) != nil {
			return usage()
		}
		peer := ""
		if fs.NArg() > 0 {
			peer = fs.Arg(0)
			if fs.Parse(fs.Args()[1:]) != nil || fs.NArg() != 0 {
				return usage()
			}
		}
		if (peer != "") == *all {
			return usage()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		*socket = frontendSocket(*socket)
		s, err := devclient.DialSocket(ctx, *socket)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea tunnel: agent socket %s: %v (is the agent running, and are you in its group?)\n", *socket, err)
			return 1
		}
		closed, err := s.CloseTunnel(ctx, peer, *all)
		if err != nil {
			fmt.Fprintf(stderr, "magrathea tunnel close: %v\n", err)
			return 1
		}
		if len(closed) == 0 {
			fmt.Fprintln(stdout, "No tunnel to close (the tunnels to the server nodes stay).")
			return 0
		}
		fmt.Fprintf(stdout, "Closed: %s. The tunnel is built again at the next packet; magrathea status -peers shows "+
			"its new path.\n", strings.Join(closed, ", "))
		return 0
	}
}

func tunnelCommand() *command {
	return &command{name: "tunnel", setup: tunnelMain, usage: tunnelUsage, subs: []*command{group("close")}}
}
