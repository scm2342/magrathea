//go:build !linux && !darwin && !openbsd && !freebsd && !windows

package main

import (
	"flag"
	"fmt"
)

// serviceMain: the service of a host without systemd needs Linux in this version (plan 42 §2.4).
func serviceMain(_ *flag.FlagSet, x cmdIO) func() int {
	return func() int {
		fmt.Fprintln(x.stderr, "magrathea service: only on Linux")
		return 1
	}
}
