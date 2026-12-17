//go:build !magrathea_agent

package main

import (
	"flag"
	"fmt"
)

// nodeOnly wraps the setup of a command of a server node (server, signer). On a system that can not be a server node
// (sys, the name of the system; S-391: Windows, where the mode 0600 of the keys is no protection), the command keeps
// its flags (the completion, -h) and stops before it writes something. sys "": the command runs.
func nodeOnly(sys, name string, setup func(fs *flag.FlagSet, x cmdIO) func() int) func(fs *flag.FlagSet, x cmdIO) func() int {
	if sys == "" {
		return setup
	}
	return func(fs *flag.FlagSet, x cmdIO) func() int {
		setup(fs, x)
		return func() int {
			fmt.Fprintf(x.stderr, "magrathea %s: %s is not a server node; this host can be a device (magrathea join)\n",
				name, sys)
			return 1
		}
	}
}
