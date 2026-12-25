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
			if err := s.SetConnected(ctx, on); err != nil {
				fmt.Fprintf(x.stderr, "magrathea %s: %s\n", name, errtext.Text(err, errtext.CLI))
				return exitCode(err)
			}
			if on {
				fmt.Fprintln(x.stdout, "Connected: the agent renews and gets the configuration, then Nebula starts.")
			} else {
				fmt.Fprintln(x.stdout, "Disconnected: Nebula stopped; the agent does not contact the network until "+
					"magrathea connect (also after a reboot).")
			}
			return 0
		}
	}
}
