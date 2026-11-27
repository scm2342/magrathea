//go:build !linux

package main

import (
	"flag"
	"fmt"
)

// upMain: the end-user mode needs Linux in this version (questions 74–76).
func upMain(_ *flag.FlagSet, x cmdIO) func() int {
	return func() int {
		fmt.Fprintln(x.stderr, "magrathea up: not available on this platform yet")
		return 1
	}
}

func downMain(_ *flag.FlagSet, x cmdIO) func() int {
	return func() int {
		fmt.Fprintln(x.stderr, "magrathea down: not available on this platform yet")
		return 1
	}
}

func alive(string) (int, bool) { return 0, false }
