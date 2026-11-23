//go:build mips || mipsle || mips64 || mips64le || (netbsd && arm64)

package main

import (
	"fmt"
	"io"
)

// serverMain on a platform without modernc.org/sqlite (plans/09, spike cross-sqlite): this host can be an agent,
// a gateway or a lighthouse, but not a Magrathea node.
func serverMain(_ []string, _ io.Reader, _, stderr io.Writer) int {
	fmt.Fprintln(stderr, "magrathea server: not available on this platform (no SQLite); this host can only be an agent")
	return 1
}
