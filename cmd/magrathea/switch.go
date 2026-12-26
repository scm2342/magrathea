package main

// magrathea connect and magrathea disconnect (release 0.33, ADR-0066): the switch of the user through the agent
// socket. Disconnect stops Nebula; the agent then does not contact the server nodes until the connect.

import (
	"flag"
	"fmt"
	"time"

	"github.com/scm2342/magrathea/internal/devclient"
	"github.com/scm2342/magrathea/internal/errtext"
)

// nebulaWait is the maximum time that magrathea connect waits until Nebula runs (DOCS-FLOWS-13).
var nebulaWait = 30 * time.Second

// switchMain is magrathea connect (on true) or magrathea disconnect.
func switchMain(on bool) func(fs *flag.FlagSet, x cmdIO) func() int {
	return func(fs *flag.FlagSet, x cmdIO) func() int {
		socket := fs.String("socket", "", socketHelpUp)
		return func() int {
			name := map[bool]string{true: "connect", false: "disconnect"}[on]
			if fs.NArg() != 0 {
				fmt.Fprintf(x.stderr, "usage: magrathea %s [-socket <agent socket>]\n", name)
				return 2
			}
			ctx, cancel := deadline(90 * time.Second)
			defer cancel()
			*socket = frontendSocket(*socket)
			s, err := devclient.DialSocket(ctx, *socket)
			if err != nil {
				fmt.Fprintf(x.stderr, "magrathea %s: %v\n", name, socketErr(*socket, err))
				return exitCode(err)
			}
			note := ""
			if !on {
				fmt.Fprintln(x.stdout, "Disconnecting: Nebula stops, and the agent sends its last report (up to 10 s)…")
				if st, err := s.Status(ctx); err == nil {
					note = devclient.DisconnectNote(st) // plan 68 §4.6: connection.end_session
				}
			}
			if err := s.SetConnected(ctx, on); err != nil {
				fmt.Fprintf(x.stderr, "magrathea %s: %s\n", name, errtext.Text(err, errtext.CLI))
				return exitCode(err)
			}
			if !on {
				fmt.Fprintln(x.stdout, "Disconnected: Nebula stopped; the agent does not contact the network until "+
					"magrathea connect (also after a reboot).")
				if note != "" {
					fmt.Fprintln(x.stdout, note+" (magrathea login)")
				}
				return 0
			}
			fmt.Fprintf(x.stdout, "Connecting: the agent renews and gets the configuration, then Nebula starts "+
				"(up to %s)…\n", nebulaWait)
			st, ok, err := s.WaitNebula(ctx, nebulaWait)
			switch {
			case err != nil:
				fmt.Fprintf(x.stderr, "magrathea connect: %s\n", errtext.Text(err, errtext.CLI))
				return exitCode(err)
			case ok:
				fmt.Fprintln(x.stdout, "Connected: Nebula runs.")
			case st.GetNebulaError() != "":
				fmt.Fprintf(x.stderr, "magrathea connect: Nebula does not start: %s (refer to magrathea status)\n",
					st.GetNebulaError())
				return codeError
			default:
				fmt.Fprintf(x.stdout, "Nebula does not run yet; the agent continues. Refer to magrathea status.\n")
			}
			return 0
		}
	}
}
