//go:build !magrathea_agent && (mips || mipsle || mips64 || mips64le || (netbsd && arm64))

package main

import (
	"flag"
	"fmt"
)

// serverCommand on a platform without modernc.org/sqlite (plans/09, spike cross-sqlite): this host can be an agent,
// a gateway or a lighthouse, but not a Magrathea node.
func serverCommand() *command {
	return leaf("server", func(_ *flag.FlagSet, x cmdIO) func() int {
		return func() int {
			fmt.Fprintln(x.stderr, "magrathea server: not available on this platform (no SQLite); this host can only be an agent")
			return 1
		}
	})
}

// backupCommand on a platform without modernc.org/sqlite: the check of a backup reads the checkpoint (plan 44 §3.7).
func backupCommand() *command {
	return leaf("backup", func(_ *flag.FlagSet, x cmdIO) func() int {
		return func() int {
			fmt.Fprintln(x.stderr, "magrathea backup: not available on this platform (no SQLite)")
			return 1
		}
	})
}
